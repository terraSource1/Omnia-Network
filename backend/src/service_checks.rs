// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Service checks set by an Admin: HTTP(S) status / latency / keyword, TCP port open, TLS
//! certificate days to expiry. Results are written as metric samples (target `check:<id>`:
//! `check.up`, `check.latency_ms`, `http.status`, `tls.days_left`), so triggers and the free
//! charts work on them like on any other metric.
//!
//! Anti-SSRF, as `alert_channels::check_webhook_url`: a check is built from fixed fields only
//! (kind, host, port, path), never a free URL; the host is resolved once and every address must
//! pass `alert_channels::refused_address` (loopback, link-local with the cloud metadata
//! addresses, unspecified, multicast, broadcast); the connection is pinned to the checked
//! addresses (no DNS rebinding), no proxy, no redirects (a 3xx is reported as such), 10 s total
//! time and 256 KB of body read at most. Private LAN targets are allowed: Omnia is a LAN monitor.
//! HTTPS status checks accept any certificate (LAN devices are often self-signed); the TLS check
//! reads the certificate's expiry and trusts nothing either. Rust-only table `service_checks`,
//! created on first use.

use crate::alert_channels::refused_address;
use crate::metrics_store::{self, Sample};
use serde_json::{json, Map, Value};
use sqlx::{Row, SqlitePool};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const MAX_CHECKS: i64 = 200;
pub const MAX_NAME_CHARS: usize = 80;
const MAX_HOST_CHARS: usize = 253;
const MAX_PATH_CHARS: usize = 512;
const MAX_KEYWORD_CHARS: usize = 128;
const MAX_BODY_BYTES: usize = 256 * 1024;
const TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_ADDRS: usize = 4;
pub const MIN_INTERVAL_MINUTES: i64 = 1;
pub const MAX_INTERVAL_MINUTES: i64 = 1440;
/// The job looks for due checks this often.
pub const POLL_INTERVAL: Duration = Duration::from_secs(30);
const CONCURRENCY: usize = 8;
const USER_AGENT: &str = "Omnia-Network-ServiceCheck/1.0";
pub const KINDS: [&str; 4] = ["http", "https", "tcp", "tls"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Http,
    Https,
    Tcp,
    Tls,
}

impl Kind {
    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "http" => Self::Http,
            "https" => Self::Https,
            "tcp" => Self::Tcp,
            "tls" => Self::Tls,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Tcp => "tcp",
            Self::Tls => "tls",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https | Self::Tls => 443,
            Self::Tcp => 0,
        }
    }
}

/// The fields an Admin sends, validated.
#[derive(Debug, Clone, PartialEq)]
pub struct CheckInput {
    pub name: String,
    pub kind: Kind,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub keyword: String,
    /// 0: any 2xx or 3xx.
    pub expect_status: u16,
    pub interval_minutes: i64,
    pub enabled: bool,
}

fn valid_host(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    !host.is_empty()
        && host.len() <= MAX_HOST_CHARS
        && host.split('.').all(|label| {
            !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-') && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn valid_path(path: &str) -> bool {
    path.starts_with('/') && path.len() <= MAX_PATH_CHARS && path.bytes().all(|b| b.is_ascii_graphic()) && !path.contains('#')
}

pub fn parse_input(body: &Map<String, Value>) -> Result<CheckInput, &'static str> {
    let text = |key: &str| body.get(key).and_then(Value::as_str).map(str::trim).unwrap_or("").to_string();
    let name = text("name");
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS || name.chars().any(char::is_control) {
        return Err("invalid_name");
    }
    let kind = Kind::parse(&text("kind")).ok_or("invalid_kind")?;
    let host = text("host").trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    if !valid_host(&host) {
        return Err("invalid_host");
    }
    let port = match body.get("port") {
        None | Some(Value::Null) => kind.default_port(),
        Some(v) => v.as_u64().filter(|p| (1..=65535).contains(p)).ok_or("invalid_port")? as u16,
    };
    if port == 0 {
        return Err("invalid_port");
    }
    let is_http = matches!(kind, Kind::Http | Kind::Https);
    let path = if is_http { Some(text("path")).filter(|p| !p.is_empty()).unwrap_or_else(|| "/".into()) } else { String::new() };
    if is_http && !valid_path(&path) {
        return Err("invalid_path");
    }
    let keyword = if is_http { text("keyword") } else { String::new() };
    if keyword.chars().count() > MAX_KEYWORD_CHARS || keyword.chars().any(char::is_control) {
        return Err("invalid_keyword");
    }
    let expect_status = match body.get("expect_status") {
        None | Some(Value::Null) => 0,
        Some(v) => v.as_u64().filter(|s| *s == 0 || (100..=599).contains(s)).ok_or("invalid_status")? as u16,
    };
    let interval_minutes = body.get("interval_minutes").map_or(Some(5), Value::as_i64).ok_or("invalid_interval")?;
    if !(MIN_INTERVAL_MINUTES..=MAX_INTERVAL_MINUTES).contains(&interval_minutes) {
        return Err("invalid_interval");
    }
    let enabled = match body.get("enabled") {
        None => true,
        Some(v) => v.as_bool().ok_or("invalid_enabled")?,
    };
    Ok(CheckInput { name, kind, host, port, path, keyword, expect_status, interval_minutes, enabled })
}

/// Which addresses a check may reach. Loopback is allowed only to the tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub allow_loopback: bool,
}

impl Policy {
    /// The production policy; under `threats::is_test_env()` with `OMNIA_TEST_CHECK_LOOPBACK=1`
    /// loopback targets are allowed, for the integration tests.
    pub fn from_env() -> Self {
        Self { allow_loopback: crate::threats::is_test_env() && std::env::var("OMNIA_TEST_CHECK_LOOPBACK").as_deref() == Ok("1") }
    }
}

pub fn address_allowed(ip: IpAddr, policy: Policy) -> bool {
    let ip = ip.to_canonical();
    if policy.allow_loopback && ip.is_loopback() {
        return true;
    }
    !refused_address(&ip)
}

/// Resolves `host` once; every address must be allowed (one refused address refuses the host).
pub async fn resolve_pinned(host: &str, port: u16, policy: Policy) -> Result<Vec<SocketAddr>, &'static str> {
    let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| "dns_failed")?
            .map_err(|_| "dns_failed")?
            .take(MAX_ADDRS)
            .collect(),
    };
    if addrs.is_empty() {
        return Err("dns_failed");
    }
    if !addrs.iter().all(|a| address_allowed(a.ip(), policy)) {
        return Err("target_not_allowed");
    }
    Ok(addrs)
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CheckResult {
    pub up: bool,
    pub latency_ms: Option<f64>,
    pub status: Option<u16>,
    pub days_left: Option<f64>,
    /// A fixed code (`dns_failed`, `target_not_allowed`, `timeout`, `connect_failed`,
    /// `unexpected_status`, `keyword_missing`, `tls_failed`, `certificate_unreadable`,
    /// `certificate_expired`), never text from the remote side.
    pub error: Option<&'static str>,
}

impl CheckResult {
    fn failed(error: &'static str) -> Self {
        Self { error: Some(error), ..Self::default() }
    }

    pub fn to_json(&self) -> Value {
        json!({ "up": self.up, "latency_ms": self.latency_ms, "status": self.status, "days_left": self.days_left, "error": self.error })
    }
}

fn elapsed_ms(start: Instant) -> f64 {
    (start.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0
}

fn status_ok(status: u16, expect: u16) -> bool {
    if expect == 0 {
        (200..400).contains(&status)
    } else {
        status == expect
    }
}

async fn check_http(input: &CheckInput, addrs: &[SocketAddr]) -> CheckResult {
    let scheme = if input.kind == Kind::Https { "https" } else { "http" };
    let host_part = match input.host.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
        _ => input.host.clone(),
    };
    let Ok(url) = reqwest::Url::parse(&format!("{scheme}://{host_part}:{}{}", input.port, input.path)) else {
        return CheckResult::failed("connect_failed");
    };
    let mut builder = reqwest::Client::builder()
        .timeout(TOTAL_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent(USER_AGENT)
        .danger_accept_invalid_certs(true);
    if input.host.parse::<IpAddr>().is_err() {
        builder = builder.resolve_to_addrs(&input.host, addrs);
    }
    let Ok(client) = builder.build() else { return CheckResult::failed("connect_failed") };
    let start = Instant::now();
    let mut response = match client.get(url).send().await {
        Ok(r) => r,
        Err(e) if e.is_timeout() => return CheckResult::failed("timeout"),
        Err(_) => return CheckResult::failed("connect_failed"),
    };
    let latency = elapsed_ms(start);
    let status = response.status().as_u16();
    let mut result = CheckResult { latency_ms: Some(latency), status: Some(status), ..CheckResult::default() };
    if !status_ok(status, input.expect_status) {
        result.error = Some("unexpected_status");
        return result;
    }
    if !input.keyword.is_empty() {
        let mut body: Vec<u8> = Vec::new();
        while body.len() < MAX_BODY_BYTES {
            match response.chunk().await {
                Ok(Some(chunk)) => body.extend_from_slice(&chunk[..chunk.len().min(MAX_BODY_BYTES - body.len())]),
                Ok(None) => break,
                Err(_) => break,
            }
        }
        if !String::from_utf8_lossy(&body).contains(&input.keyword) {
            result.error = Some("keyword_missing");
            return result;
        }
    }
    result.up = true;
    result
}

async fn check_tcp(addrs: &[SocketAddr]) -> CheckResult {
    let start = Instant::now();
    match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addrs)).await {
        Ok(Ok(_)) => CheckResult { up: true, latency_ms: Some(elapsed_ms(start)), ..CheckResult::default() },
        Ok(Err(_)) => CheckResult::failed("connect_failed"),
        Err(_) => CheckResult::failed("timeout"),
    }
}

// ---------- TLS certificate expiry ----------

/// Accepts any certificate: the check only reads its expiry.
#[derive(Debug)]
struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// One DER element at `pos`: (tag, content start, content end).
pub(crate) fn der_element(buf: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    let tag = *buf.get(pos)?;
    let first = *buf.get(pos + 1)? as usize;
    let (len, start) = if first < 0x80 {
        (first, pos + 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let bytes = buf.get(pos + 2..pos + 2 + n)?;
        (bytes.iter().fold(0usize, |acc, b| (acc << 8) | *b as usize), pos + 2 + n)
    };
    let end = start.checked_add(len)?;
    (end <= buf.len()).then_some((tag, start, end))
}

/// UTCTime (YYMMDDHHMMSSZ) or GeneralizedTime (YYYYMMDDHHMMSSZ) as Unix seconds.
fn der_time(tag: u8, text: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(text).ok()?.strip_suffix('Z')?;
    let (year, rest) = match tag {
        0x17 if text.len() == 12 => {
            let yy: i32 = text.get(..2)?.parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &text[2..])
        }
        0x18 if text.len() == 14 => (text.get(..4)?.parse().ok()?, &text[4..]),
        _ => return None,
    };
    let num = |range: std::ops::Range<usize>| rest.get(range).and_then(|s| s.parse::<u32>().ok());
    let date = chrono::NaiveDate::from_ymd_opt(year, num(0..2)?, num(2..4)?)?;
    Some(date.and_hms_opt(num(4..6)?, num(6..8)?, num(8..10)?)?.and_utc().timestamp())
}

/// The `notAfter` of an X.509 certificate (DER), as Unix seconds.
pub fn certificate_not_after(der: &[u8]) -> Option<i64> {
    let (tag, cert_start, _) = der_element(der, 0)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs_start, tbs_end) = der_element(der, cert_start)?;
    if tag != 0x30 {
        return None;
    }
    let mut pos = tbs_start;
    // optional explicit version [0]
    let (tag, _, end) = der_element(der, pos)?;
    if tag == 0xa0 {
        pos = end;
    }
    // serialNumber, signature, issuer
    for expected in [0x02, 0x30, 0x30] {
        let (tag, _, end) = der_element(der, pos)?;
        if tag != expected || end > tbs_end {
            return None;
        }
        pos = end;
    }
    let (tag, validity_start, _) = der_element(der, pos)?;
    if tag != 0x30 {
        return None;
    }
    let (_, _, not_before_end) = der_element(der, validity_start)?;
    let (tag, start, end) = der_element(der, not_before_end)?;
    der_time(tag, &der[start..end])
}

fn leaf_certificate(host: &str, addrs: &[SocketAddr]) -> Result<Vec<u8>, &'static str> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|_| "tls_failed")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    let name = match host.parse::<IpAddr>() {
        Ok(ip) => rustls::pki_types::ServerName::from(ip),
        Err(_) => rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|_| "tls_failed")?,
    };
    let mut socket = addrs
        .iter()
        .find_map(|a| std::net::TcpStream::connect_timeout(a, CONNECT_TIMEOUT).ok())
        .ok_or("connect_failed")?;
    socket.set_read_timeout(Some(CONNECT_TIMEOUT)).map_err(|_| "tls_failed")?;
    socket.set_write_timeout(Some(CONNECT_TIMEOUT)).map_err(|_| "tls_failed")?;
    let mut tls = rustls::ClientConnection::new(Arc::new(config), name).map_err(|_| "tls_failed")?;
    for _ in 0..32 {
        if !tls.is_handshaking() {
            break;
        }
        match tls.complete_io(&mut socket) {
            Ok((0, 0)) | Err(_) => return Err("tls_failed"),
            Ok(_) => {}
        }
    }
    let certs = tls.peer_certificates().filter(|c| !c.is_empty()).ok_or("tls_failed")?;
    Ok(certs[0].as_ref().to_vec())
}

async fn check_tls(host: &str, addrs: &[SocketAddr]) -> CheckResult {
    let (host, addrs) = (host.to_string(), addrs.to_vec());
    let start = Instant::now();
    let leaf = tokio::time::timeout(TOTAL_TIMEOUT, tokio::task::spawn_blocking(move || leaf_certificate(&host, &addrs))).await;
    let der = match leaf {
        Ok(Ok(Ok(der))) => der,
        Ok(Ok(Err(e))) => return CheckResult::failed(e),
        Ok(Err(_)) => return CheckResult::failed("tls_failed"),
        Err(_) => return CheckResult::failed("timeout"),
    };
    let latency = elapsed_ms(start);
    let Some(not_after) = certificate_not_after(&der) else {
        return CheckResult { latency_ms: Some(latency), ..CheckResult::failed("certificate_unreadable") };
    };
    let days_left = ((not_after as f64 - crate::util_time::now_secs()) / 86_400.0 * 10.0).round() / 10.0;
    let up = days_left > 0.0;
    CheckResult { up, latency_ms: Some(latency), days_left: Some(days_left), error: (!up).then_some("certificate_expired"), ..CheckResult::default() }
}

/// Runs one check now (resolution, address checks, the probe).
pub async fn run_check(input: &CheckInput, policy: Policy) -> CheckResult {
    let addrs = match resolve_pinned(&input.host, input.port, policy).await {
        Ok(addrs) => addrs,
        Err(e) => return CheckResult::failed(e),
    };
    match input.kind {
        Kind::Http | Kind::Https => check_http(input, &addrs).await,
        Kind::Tcp => check_tcp(&addrs).await,
        Kind::Tls => check_tls(&input.host, &addrs).await,
    }
}

/// The samples one result writes.
pub fn samples_of(id: i64, result: &CheckResult, ts: f64) -> Vec<Sample> {
    let target = format!("check:{id}");
    let mut out = vec![Sample { source: "check", device_id: None, target: target.clone(), metric: "check.up".into(), value: if result.up { 1.0 } else { 0.0 }, ts }];
    let mut push = |metric: &str, value: Option<f64>| {
        if let Some(value) = value {
            out.push(Sample { source: "check", device_id: None, target: target.clone(), metric: metric.into(), value, ts });
        }
    };
    push("check.latency_ms", result.latency_ms);
    push("http.status", result.status.map(f64::from));
    push("tls.days_left", result.days_left);
    out
}

// ---------- storage ----------

pub async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS service_checks (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, kind TEXT NOT NULL, \
         host TEXT NOT NULL, port INTEGER NOT NULL, path TEXT NOT NULL DEFAULT '', keyword TEXT NOT NULL DEFAULT '', \
         expect_status INTEGER NOT NULL DEFAULT 0, interval_minutes INTEGER NOT NULL DEFAULT 5, enabled INTEGER NOT NULL DEFAULT 1, \
         last_checked_at REAL, last_up INTEGER, last_latency_ms REAL, last_status INTEGER, last_days_left REAL, last_error TEXT, \
         created_at TEXT NOT NULL, created_by TEXT NOT NULL DEFAULT '')",
    )
    .execute(pool)
    .await
    .map(|_| ())
}

/// A stored check with its last result.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredCheck {
    pub id: i64,
    pub input: CheckInput,
    pub last_checked_at: Option<f64>,
    pub last: Option<CheckResult>,
}

impl StoredCheck {
    pub fn to_json(&self) -> Value {
        let i = &self.input;
        json!({
            "id": self.id, "name": i.name, "kind": i.kind.as_str(), "host": i.host, "port": i.port, "path": i.path,
            "keyword": i.keyword, "expect_status": i.expect_status, "interval_minutes": i.interval_minutes, "enabled": i.enabled,
            "target": format!("check:{}", self.id), "last_checked_at": self.last_checked_at,
            "last": self.last.as_ref().map(CheckResult::to_json),
        })
    }
}

const COLUMNS: &str = "id, name, kind, host, port, path, keyword, expect_status, interval_minutes, enabled, last_checked_at, last_up, \
                       last_latency_ms, last_status, last_days_left, last_error";

/// The fixed error codes, so a stored code maps back to a `&'static str`.
const ERRORS: [&str; 9] = [
    "dns_failed", "target_not_allowed", "timeout", "connect_failed", "unexpected_status", "keyword_missing", "tls_failed",
    "certificate_unreadable", "certificate_expired",
];

fn from_row(row: &sqlx::sqlite::SqliteRow) -> Option<StoredCheck> {
    let input = CheckInput {
        name: row.try_get("name").ok()?,
        kind: Kind::parse(&row.try_get::<String, _>("kind").ok()?)?,
        host: row.try_get("host").ok()?,
        port: u16::try_from(row.try_get::<i64, _>("port").ok()?).ok()?,
        path: row.try_get("path").ok()?,
        keyword: row.try_get("keyword").ok()?,
        expect_status: u16::try_from(row.try_get::<i64, _>("expect_status").ok()?).unwrap_or(0),
        interval_minutes: row.try_get("interval_minutes").ok()?,
        enabled: row.try_get::<i64, _>("enabled").ok()? != 0,
    };
    let last_checked_at: Option<f64> = row.try_get("last_checked_at").ok()?;
    let last = last_checked_at.map(|_| {
        let code: Option<String> = row.try_get("last_error").ok().flatten();
        CheckResult {
            up: row.try_get::<Option<i64>, _>("last_up").ok().flatten().unwrap_or(0) != 0,
            latency_ms: row.try_get("last_latency_ms").ok().flatten(),
            status: row.try_get::<Option<i64>, _>("last_status").ok().flatten().and_then(|s| u16::try_from(s).ok()),
            days_left: row.try_get("last_days_left").ok().flatten(),
            error: code.and_then(|c| ERRORS.iter().copied().find(|e| *e == c)),
        }
    });
    Some(StoredCheck { id: row.try_get("id").ok()?, input, last_checked_at, last })
}

pub async fn list(pool: &SqlitePool) -> Result<Vec<StoredCheck>, sqlx::Error> {
    ensure_table(pool).await?;
    let rows = sqlx::query(&format!("SELECT {COLUMNS} FROM service_checks ORDER BY id")).fetch_all(pool).await?;
    Ok(rows.iter().filter_map(from_row).collect())
}

pub async fn get(pool: &SqlitePool, id: i64) -> Result<Option<StoredCheck>, sqlx::Error> {
    ensure_table(pool).await?;
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM service_checks WHERE id = ?")).bind(id).fetch_optional(pool).await?;
    Ok(row.as_ref().and_then(from_row))
}

pub async fn count(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    ensure_table(pool).await?;
    sqlx::query_scalar("SELECT COUNT(*) FROM service_checks").fetch_one(pool).await
}

pub async fn insert(pool: &SqlitePool, input: &CheckInput, actor: &str) -> Result<i64, sqlx::Error> {
    ensure_table(pool).await?;
    let done = sqlx::query(
        "INSERT INTO service_checks (name, kind, host, port, path, keyword, expect_status, interval_minutes, enabled, created_at, created_by) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&input.name)
    .bind(input.kind.as_str())
    .bind(&input.host)
    .bind(i64::from(input.port))
    .bind(&input.path)
    .bind(&input.keyword)
    .bind(i64::from(input.expect_status))
    .bind(input.interval_minutes)
    .bind(input.enabled)
    .bind(crate::util_time::now_iso())
    .bind(actor)
    .execute(pool)
    .await?;
    Ok(done.last_insert_rowid())
}

pub async fn update(pool: &SqlitePool, id: i64, input: &CheckInput) -> Result<bool, sqlx::Error> {
    ensure_table(pool).await?;
    let done = sqlx::query(
        "UPDATE service_checks SET name = ?, kind = ?, host = ?, port = ?, path = ?, keyword = ?, expect_status = ?, interval_minutes = ?, \
         enabled = ?, last_checked_at = NULL WHERE id = ?",
    )
    .bind(&input.name)
    .bind(input.kind.as_str())
    .bind(&input.host)
    .bind(i64::from(input.port))
    .bind(&input.path)
    .bind(&input.keyword)
    .bind(i64::from(input.expect_status))
    .bind(input.interval_minutes)
    .bind(input.enabled)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

pub async fn delete(pool: &SqlitePool, id: i64) -> Result<bool, sqlx::Error> {
    ensure_table(pool).await?;
    Ok(sqlx::query("DELETE FROM service_checks WHERE id = ?").bind(id).execute(pool).await?.rows_affected() > 0)
}

/// Stores the result on the check and as metric samples.
pub async fn save_result(pool: &SqlitePool, id: i64, result: &CheckResult, ts: f64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE service_checks SET last_checked_at = ?, last_up = ?, last_latency_ms = ?, last_status = ?, last_days_left = ?, last_error = ? WHERE id = ?",
    )
    .bind(ts)
    .bind(result.up)
    .bind(result.latency_ms)
    .bind(result.status.map(i64::from))
    .bind(result.days_left)
    .bind(result.error)
    .bind(id)
    .execute(pool)
    .await?;
    metrics_store::record_samples(pool, &samples_of(id, result, ts)).await
}

/// Runs the checks that are due at `now`, at most `CONCURRENCY` at a time.
pub async fn run_due(pool: &SqlitePool, now: f64, policy: Policy) -> Result<usize, sqlx::Error> {
    let due: Vec<StoredCheck> = list(pool)
        .await?
        .into_iter()
        .filter(|c| c.input.enabled && c.last_checked_at.is_none_or(|at| now - at >= c.input.interval_minutes as f64 * 60.0 - 1.0))
        .collect();
    let gate = Arc::new(tokio::sync::Semaphore::new(CONCURRENCY));
    let mut tasks = tokio::task::JoinSet::new();
    for check in due {
        let (gate, pool) = (gate.clone(), pool.clone());
        tasks.spawn(async move {
            let _permit = gate.acquire_owned().await;
            let result = run_check(&check.input, policy).await;
            save_result(&pool, check.id, &result, crate::util_time::now_secs()).await
        });
    }
    let mut done = 0;
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Ok(())) => done += 1,
            Ok(Err(e)) => tracing::warn!("service check result not saved: {e}"),
            Err(e) => tracing::warn!("service check task failed: {e}"),
        }
    }
    Ok(done)
}

/// The background loop; does nothing while no check exists.
pub async fn run(pool: SqlitePool) {
    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    loop {
        ticker.tick().await;
        let exists = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'service_checks'")
            .fetch_one(&pool)
            .await
            .is_ok_and(|n| n > 0);
        if !exists {
            continue;
        }
        if let Err(e) = run_due(&pool, crate::util_time::now_secs(), Policy::from_env()).await {
            tracing::warn!("service checks failed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const STRICT: Policy = Policy { allow_loopback: false };
    const LOOPBACK: Policy = Policy { allow_loopback: true };

    fn body(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    fn input(kind: Kind, port: u16) -> CheckInput {
        CheckInput { name: "t".into(), kind, host: "127.0.0.1".into(), port, path: "/health".into(), keyword: String::new(), expect_status: 0, interval_minutes: 5, enabled: true }
    }

    #[test]
    fn input_is_fixed_fields_only() {
        let ok = parse_input(&body(json!({"name": "Web", "kind": "https", "host": "Intranet.local"}))).unwrap();
        assert_eq!((ok.port, ok.path.as_str(), ok.host.as_str(), ok.interval_minutes), (443, "/", "intranet.local", 5));
        for (field, value, error) in [
            ("kind", json!("ftp"), "invalid_kind"),
            ("kind", json!("file"), "invalid_kind"),
            ("host", json!("a b"), "invalid_host"),
            ("host", json!("http://x"), "invalid_host"),
            ("host", json!("user@host"), "invalid_host"),
            ("port", json!(0), "invalid_port"),
            ("port", json!(70000), "invalid_port"),
            ("path", json!("no-slash"), "invalid_path"),
            ("path", json!("/a b"), "invalid_path"),
            ("expect_status", json!(42), "invalid_status"),
            ("interval_minutes", json!(0), "invalid_interval"),
        ] {
            let mut b = body(json!({"name": "Web", "kind": "https", "host": "intranet.local"}));
            b.insert(field.into(), value);
            assert_eq!(parse_input(&b), Err(error), "{field}");
        }
        assert_eq!(parse_input(&body(json!({"name": "p", "kind": "tcp", "host": "10.0.0.1"}))), Err("invalid_port"));
        let v6 = parse_input(&body(json!({"name": "p", "kind": "tcp", "host": "[fd00::1]", "port": 22}))).unwrap();
        assert_eq!(v6.host, "fd00::1");
    }

    #[test]
    fn refused_addresses_and_lan_allowed() {
        for bad in ["127.0.0.1", "::1", "169.254.169.254", "fd00:ec2::254", "0.0.0.0", "::ffff:127.0.0.1", "224.0.0.1", "100.100.100.200"] {
            assert!(!address_allowed(bad.parse().unwrap(), STRICT), "{bad}");
        }
        for good in ["192.168.1.10", "10.0.0.1", "fd12::5", "93.184.216.34"] {
            assert!(address_allowed(good.parse().unwrap(), STRICT), "{good}");
        }
        assert!(address_allowed("127.0.0.1".parse().unwrap(), LOOPBACK));
        assert!(!address_allowed("169.254.169.254".parse().unwrap(), LOOPBACK));
    }

    #[tokio::test]
    async fn loopback_and_metadata_are_refused_before_connecting() {
        let result = run_check(&input(Kind::Tcp, 22), STRICT).await;
        assert_eq!(result.error, Some("target_not_allowed"));
        let result = run_check(&CheckInput { host: "169.254.169.254".into(), ..input(Kind::Http, 80) }, LOOPBACK).await;
        assert_eq!(result.error, Some("target_not_allowed"));
        let result = run_check(&CheckInput { host: "localhost".into(), ..input(Kind::Http, 80) }, STRICT).await;
        assert!(matches!(result.error, Some("target_not_allowed" | "dns_failed")));
    }

    async fn http_server(answer: &'static str) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = socket.read(&mut buf).await;
                let _ = socket.write_all(answer.as_bytes()).await;
            }
        });
        port
    }

    #[tokio::test]
    async fn http_status_keyword_and_no_redirects() {
        let port = http_server("HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nall is well").await;
        let ok = run_check(&CheckInput { keyword: "well".into(), ..input(Kind::Http, port) }, LOOPBACK).await;
        assert!(ok.up, "{ok:?}");
        assert_eq!(ok.status, Some(200));
        assert!(ok.latency_ms.is_some());
        let missing = run_check(&CheckInput { keyword: "broken".into(), ..input(Kind::Http, port) }, LOOPBACK).await;
        assert_eq!((missing.up, missing.error), (false, Some("keyword_missing")));
        let wrong = run_check(&CheckInput { expect_status: 204, ..input(Kind::Http, port) }, LOOPBACK).await;
        assert_eq!(wrong.error, Some("unexpected_status"));

        let redirect = http_server("HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        let moved = run_check(&CheckInput { expect_status: 200, ..input(Kind::Http, redirect) }, LOOPBACK).await;
        assert_eq!((moved.status, moved.error), (Some(302), Some("unexpected_status")), "the redirect is not followed");
    }

    #[tokio::test]
    async fn tcp_open_and_closed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(run_check(&input(Kind::Tcp, port), LOOPBACK).await.up);
        drop(listener);
        let closed = run_check(&input(Kind::Tcp, port), LOOPBACK).await;
        assert_eq!((closed.up, closed.error), (false, Some("connect_failed")));
    }

    #[tokio::test]
    async fn tls_against_plain_http_fails_cleanly() {
        let port = http_server("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n").await;
        let result = run_check(&input(Kind::Tls, port), LOOPBACK).await;
        assert_eq!((result.up, result.error), (false, Some("tls_failed")));
    }

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 0x80 {
            out.push(content.len() as u8);
        } else {
            out.extend([0x82, (content.len() >> 8) as u8, content.len() as u8]);
        }
        out.extend_from_slice(content);
        out
    }

    fn certificate(not_after: (u8, &str), with_version: bool, padding: usize) -> Vec<u8> {
        let validity = [tlv(0x17, b"250101000000Z"), tlv(not_after.0, not_after.1.as_bytes())].concat();
        let mut tbs = Vec::new();
        if with_version {
            tbs.extend(tlv(0xa0, &tlv(0x02, &[2])));
        }
        tbs.extend(tlv(0x02, &[1, 2, 3]));
        tbs.extend(tlv(0x30, &tlv(0x06, &[0x2a])));
        tbs.extend(tlv(0x30, &vec![0x05; padding]));
        tbs.extend(tlv(0x30, &validity));
        tbs.extend(tlv(0x30, &[]));
        [tlv(0x30, &[tlv(0x30, &tbs), tlv(0x30, &[]), tlv(0x03, &[0])].concat())].concat()
    }

    #[test]
    fn reads_not_after_from_der() {
        assert_eq!(certificate_not_after(&certificate((0x17, "300101000000Z"), true, 4)), Some(1_893_456_000));
        assert_eq!(certificate_not_after(&certificate((0x18, "20491231235959Z"), false, 300)), Some(2_524_607_999));
        assert_eq!(certificate_not_after(&certificate((0x17, "990101000000Z"), true, 0)), Some(915_148_800));
        assert_eq!(certificate_not_after(&certificate((0x17, "garbage"), true, 0)), None);
    }

    #[test]
    fn der_parser_never_panics_on_junk() {
        let good = certificate((0x17, "300101000000Z"), true, 200);
        for cut in 0..good.len() {
            let _ = certificate_not_after(&good[..cut]);
        }
        let mut seed: u32 = 7;
        for _ in 0..2000 {
            let bytes: Vec<u8> = (0..64)
                .map(|_| {
                    seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                    (seed >> 16) as u8
                })
                .collect();
            let _ = certificate_not_after(&bytes);
            let _ = certificate_not_after(&[&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff][..], &bytes].concat());
        }
    }

    #[test]
    fn results_become_samples() {
        let result = CheckResult { up: true, latency_ms: Some(12.5), status: Some(200), days_left: None, error: None };
        let samples = samples_of(3, &result, 100.0);
        let names: Vec<&str> = samples.iter().map(|s| s.metric.as_str()).collect();
        assert_eq!(names, vec!["check.up", "check.latency_ms", "http.status"]);
        assert!(samples.iter().all(|s| s.target == "check:3" && s.source == "check"));
    }
}
