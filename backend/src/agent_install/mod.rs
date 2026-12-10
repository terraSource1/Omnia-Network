// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! One-command agent install (session 20d): Omnia serves the Rust `omnia-agent` it was given and
//! the two scripts that install it, so an Admin connects a PC or server with ONE command.
//!
//! - `GET /api/endpoint/install/linux.sh` and `GET /api/endpoint/install/windows.ps1`: the install
//!   scripts, made from the fixed templates next to this file. The only values put in are Omnia's own
//!   URL (from the request's Host, validated), the public signing key and the package's SHA-256;
//!   nothing secret. The one-time enrolment code is typed by the Admin on the device's command line
//!   and never appears in a served file.
//! - `GET /api/endpoint/install/package/:platform` (`linux-x86_64`, `windows-x86_64`): the agent
//!   binary, streamed from `<project root>/agent_dist/<platform>/` (not in Git, filled by
//!   `backend/deploy/agent_dist.sh`); `.../sha256` its SHA-256. A missing package is a 404
//!   `agent_package_not_available`, never a crash.
//! - `GET /api/endpoint/install/ca.pem`: the root certificate of the private CA behind Omnia's HTTPS
//!   proxy (Caddy `tls internal`), `<project root>/agent_dist/ca.pem`, placed by
//!   `backend/deploy/agent_dist.sh --ca FILE` or `--ca-from-caddy`. Its fingerprint is the SHA-256 of
//!   the FILE as served (not of the DER): the commands on the page download it without checking TLS,
//!   compare that hash with the one the logged-in Admin was shown, and only then download the script
//!   and the package checking TLS against exactly that CA. A missing file is a 404 `agent_ca_not_available`.
//! - `GET /api/endpoint/agents/install-packages` (Admin, through the `/api/endpoint/agents` rule):
//!   which packages this server has, with their SHA-256, and the CA file's SHA-256, for the
//!   "Connect a PC or server" page.
//!
//! The public routes answer only while the endpoint agents are switched on (like the enrolment),
//! only to GET, and are rate limited per source address and in total. They reveal nothing but the
//! files themselves and the public key.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::util_time::now_secs;
use axum::body::Body;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path as FsPath, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

/// Folder of the built packages, relative to the project root (never committed).
pub const DIST_DIR: &str = "agent_dist";
pub const SCRIPT_LINUX_PATH: &str = "/api/endpoint/install/linux.sh";
pub const SCRIPT_WINDOWS_PATH: &str = "/api/endpoint/install/windows.ps1";
pub const CA_PATH: &str = "/api/endpoint/install/ca.pem";
/// The private CA root in `agent_dist/` (one PEM certificate).
pub const CA_FILE: &str = "ca.pem";
/// A CA file larger than this is not served (one root is under 2 KiB).
const MAX_CA_BYTES: u64 = 64 * 1024;
const PACKAGE_PREFIX: &str = "/api/endpoint/install/package/";
/// Install requests per source address and minute (a script, its package and a hash check are 3).
const PER_IP_PER_MINUTE: u32 = 20;
/// Install requests per minute, all sources together.
const TOTAL_PER_MINUTE: u32 = 300;
/// Source addresses tracked at most (halved under Lite).
const IPS_CAP: usize = 4096;
/// A package larger than this is not served (an agent is a few MB).
const MAX_PACKAGE_BYTES: u64 = 256 * 1024 * 1024;

const LINUX_TEMPLATE: &str = include_str!("install.sh.tmpl");
const WINDOWS_TEMPLATE: &str = include_str!("install.ps1.tmpl");

/// A package Omnia can serve: its id in the URL, the OS of its enrolment code and the file name.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Platform {
    pub id: &'static str,
    pub os: &'static str,
    pub file: &'static str,
}

pub const PLATFORMS: [Platform; 2] = [
    Platform { id: "linux-x86_64", os: "linux", file: "omnia-agent" },
    Platform { id: "windows-x86_64", os: "windows", file: "omnia-agent.exe" },
];

pub fn platform(id: &str) -> Option<Platform> {
    PLATFORMS.iter().copied().find(|p| p.id == id)
}

/// Whether `access_control` lets this request past the session check (only while the agents are
/// on, which the caller checks): GET on the two scripts, a package or a package's hash. Exact
/// paths only; anything else under `/api/endpoint/install/` needs a session like any route.
pub fn is_public(method: &Method, path: &str) -> bool {
    if method != Method::GET {
        return false;
    }
    if path == SCRIPT_LINUX_PATH || path == SCRIPT_WINDOWS_PATH || path == CA_PATH {
        return true;
    }
    let Some(rest) = path.strip_prefix(PACKAGE_PREFIX) else { return false };
    let id = rest.strip_suffix("/sha256").unwrap_or(rest);
    platform(id).is_some()
}

/// Fixed-window counters: (minute, count) in total and per source address.
struct Limiter {
    total: (u64, u32),
    per_ip: HashMap<IpAddr, (u64, u32)>,
}

static LIMITER: Mutex<Option<Limiter>> = Mutex::new(None);

fn allowed_at(ip: IpAddr, lite: bool, minute: u64) -> bool {
    let cap = if lite { IPS_CAP / 2 } else { IPS_CAP };
    let mut guard = LIMITER.lock().unwrap_or_else(|p| p.into_inner());
    let limiter = guard.get_or_insert_with(|| Limiter { total: (minute, 0), per_ip: HashMap::new() });
    if limiter.total.0 != minute {
        limiter.total = (minute, 0);
    }
    if limiter.total.1 >= TOTAL_PER_MINUTE {
        return false;
    }
    if !limiter.per_ip.contains_key(&ip) && limiter.per_ip.len() >= cap {
        limiter.per_ip.retain(|_, (w, _)| *w == minute);
        if limiter.per_ip.len() >= cap {
            return false;
        }
    }
    let entry = limiter.per_ip.entry(ip).or_insert((minute, 0));
    if entry.0 != minute {
        *entry = (minute, 0);
    }
    if entry.1 >= PER_IP_PER_MINUTE {
        return false;
    }
    entry.1 += 1;
    limiter.total.1 += 1;
    true
}

/// The checks every public install route makes first: agents on, then the rate limit.
async fn gate(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap) -> Option<Response> {
    if !crate::endpoint_agents::enabled(&ctx.pool).await {
        return Some(detail(StatusCode::SERVICE_UNAVAILABLE, "endpoint_agents_disabled"));
    }
    let source = crate::endpoint_agents::agent_client_ip(peer.ip(), headers);
    if !allowed_at(source, ctx.settings.lite, (now_secs() / 60.0) as u64) {
        return Some(detail(StatusCode::TOO_MANY_REQUESTS, "too_many_install_requests"));
    }
    None
}

/// A Host header Omnia accepts in a script: a DNS name or IPv4 address, or a bracketed IPv6
/// address, with an optional port. Nothing that could break out of a quoted shell/PowerShell string.
pub fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 260 {
        return false;
    }
    let port_ok = |p: &str| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n));
    if let Some(rest) = host.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else { return false };
        let ip_ok = inner.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.') && inner.parse::<std::net::Ipv6Addr>().is_ok();
        return ip_ok && (after.is_empty() || after.strip_prefix(':').is_some_and(port_ok));
    }
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    let label_ok = |l: &str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    name.len() <= 253 && name.split('.').all(label_ok) && port.is_none_or(port_ok)
}

/// Omnia's own URL as the device reaches it: the request's Host (validated) and `https` when the
/// request came over Omnia's own TLS (session 4n B) or a trusted reverse proxy
/// (`OMNIA_TRUSTED_PROXY`) says the browser used it. None for a Host that is not acceptable.
pub fn server_url(peer: IpAddr, headers: &HeaderMap) -> Option<String> {
    url_for(headers, crate::firewall::is_trusted_proxy(peer), crate::https::request_is_direct_tls())
}

/// [`server_url`] once it is known whether the peer is a trusted proxy (any other peer's
/// `X-Forwarded-Proto`, a local process's included, is ignored) and whether the connection is
/// Omnia's own TLS.
fn url_for(headers: &HeaderMap, from_trusted_proxy: bool, direct_tls: bool) -> Option<String> {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).map(str::trim)?;
    if !valid_host(host) {
        return None;
    }
    let proxied_https = from_trusted_proxy
        && headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).is_some_and(|v| v.trim().eq_ignore_ascii_case("https"));
    Some(format!("{}://{host}", if proxied_https || direct_tls { "https" } else { "http" }))
}

/// Cached SHA-256 per package file, keyed by its size and modification time.
static HASHES: Mutex<Option<HashMap<PathBuf, (u64, Option<SystemTime>, String)>>> = Mutex::new(None);

pub fn package_path(root: &FsPath, p: Platform) -> PathBuf {
    root.join(DIST_DIR).join(p.id).join(p.file)
}

/// The package's size and SHA-256, None when it is missing (or not a regular file, or too large).
pub fn package_info(root: &FsPath, p: Platform) -> Option<(u64, String)> {
    let path = package_path(root, p);
    let meta = std::fs::metadata(&path).ok().filter(|m| m.is_file() && m.len() > 0 && m.len() <= MAX_PACKAGE_BYTES)?;
    let modified = meta.modified().ok();
    {
        let guard = HASHES.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((len, when, sha)) = guard.as_ref().and_then(|m| m.get(&path)) {
            if *len == meta.len() && *when == modified {
                return Some((*len, sha.clone()));
            }
        }
    }
    let mut file = std::fs::File::open(&path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let sha = hex::encode(hasher.finalize());
    let mut guard = HASHES.lock().unwrap_or_else(|e| e.into_inner());
    guard.get_or_insert_with(HashMap::new).insert(path, (meta.len(), modified, sha.clone()));
    Some((meta.len(), sha))
}

/// The CA root file's bytes and SHA-256 (of the file), None when it is missing or is not exactly
/// one PEM certificate (agent_dist.sh checks the certificate itself; this keeps a stray file out).
pub fn ca_info(root: &FsPath) -> Option<(Vec<u8>, String)> {
    let path = root.join(DIST_DIR).join(CA_FILE);
    std::fs::metadata(&path).ok().filter(|m| m.is_file() && m.len() > 0 && m.len() <= MAX_CA_BYTES)?;
    let bytes = std::fs::read(&path).ok()?;
    let text = std::str::from_utf8(&bytes).ok().filter(|t| t.is_ascii())?;
    let one = text.matches("-----BEGIN CERTIFICATE-----").count() == 1 && text.matches("-----END CERTIFICATE-----").count() == 1;
    one.then(|| {
        let sha = hex::encode(Sha256::digest(&bytes));
        (bytes, sha)
    })
}

async fn ca_info_async(root: PathBuf) -> Option<(Vec<u8>, String)> {
    tokio::task::spawn_blocking(move || ca_info(&root)).await.ok().flatten()
}

/// The CA the install commands pin: Omnia's local CA (`data/tls/ca.crt`) when this request came
/// over Omnia's own TLS (session 4n B), else the proxy's CA file in `agent_dist/`.
async fn ca_for_request(root: PathBuf) -> Option<(Vec<u8>, String)> {
    if crate::https::request_is_direct_tls() {
        if let Some((pem, sha)) = crate::https::local_ca() {
            return Some((pem.into_bytes(), sha));
        }
    }
    ca_info_async(root).await
}

async fn package_info_async(root: PathBuf, p: Platform) -> Option<(u64, String)> {
    tokio::task::spawn_blocking(move || package_info(&root, p)).await.ok().flatten()
}

fn not_available() -> Response {
    detail(StatusCode::NOT_FOUND, "agent_package_not_available")
}

fn text(body: String, content_type: &'static str, download: Option<&'static str>) -> Response {
    let mut response = (StatusCode::OK, body).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    if let Some(name) = download {
        if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
            headers.insert(header::CONTENT_DISPOSITION, value);
        }
    }
    response
}

/// The script made from a template: every placeholder replaced by a value already checked
/// (URL by [`valid_host`], hex key, hex hashes; `ca_sha256` empty when Omnia has no CA file), so
/// none can carry a quote or a newline.
pub fn render_script(template: &str, url: &str, public_key: &str, sha256: &str, ca_sha256: &str, platform_id: &str) -> Option<String> {
    let hex64 = |v: &str| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit());
    let url_ok = url.bytes().all(|b| b.is_ascii_alphanumeric() || b".:/[]-".contains(&b));
    if !(hex64(public_key) && hex64(sha256) && (ca_sha256.is_empty() || hex64(ca_sha256)) && url_ok) {
        return None;
    }
    Some(
        template
            .replace("@@OMNIA_URL@@", url)
            .replace("@@PUBLIC_KEY@@", &public_key.to_ascii_lowercase())
            .replace("@@SHA256@@", &sha256.to_ascii_lowercase())
            .replace("@@CA_SHA256@@", &ca_sha256.to_ascii_lowercase())
            .replace("@@PLATFORM@@", platform_id),
    )
}

/// `GET /api/endpoint/install/ca.pem` (public while the agents are on): the private CA root.
async fn ca_pem(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap) -> Response {
    if let Some(refused) = gate(ctx, peer, headers).await {
        return refused;
    }
    match ca_for_request(ctx.settings.project_root.clone()).await {
        Some((bytes, _)) => text(String::from_utf8_lossy(&bytes).into_owned(), "application/x-pem-file", Some("omnia-ca.pem")),
        None => detail(StatusCode::NOT_FOUND, "agent_ca_not_available"),
    }
}

/// `GET /api/endpoint/install/linux.sh`, `.../windows.ps1` and `.../ca.pem` (public while the
/// agents are on).
pub async fn script(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(name): Path<String>) -> Response {
    if name == CA_FILE {
        return ca_pem(&ctx, peer, &headers).await;
    }
    let (template, platform_id, content_type, file) = match name.as_str() {
        "linux.sh" => (LINUX_TEMPLATE, "linux-x86_64", "text/x-shellscript; charset=utf-8", "omnia-install.sh"),
        "windows.ps1" => (WINDOWS_TEMPLATE, "windows-x86_64", "text/plain; charset=utf-8", "omnia-install.ps1"),
        _ => return detail(StatusCode::NOT_FOUND, "Not Found"),
    };
    if let Some(refused) = gate(&ctx, peer, &headers).await {
        return refused;
    }
    let Some(url) = server_url(peer.ip(), &headers) else {
        return detail(StatusCode::BAD_REQUEST, "invalid_host");
    };
    let Some(p) = platform(platform_id) else { return not_available() };
    let Some((_, sha)) = package_info_async(ctx.settings.project_root.clone(), p).await else {
        return not_available();
    };
    let key = match crate::endpoint_signing::load_or_create(&ctx.settings.project_root) {
        Ok(key) => crate::endpoint_signing::public_key_hex(&key),
        Err(e) => {
            tracing::error!("install script: signing key not available: {e}");
            return crate::py_compat::internal_server_error();
        }
    };
    let ca_sha = ca_for_request(ctx.settings.project_root.clone()).await.map(|(_, sha)| sha).unwrap_or_default();
    match render_script(template, &url, &key, &sha, &ca_sha, p.id) {
        Some(body) => text(body, content_type, Some(file)),
        None => detail(StatusCode::BAD_REQUEST, "invalid_host"),
    }
}

/// `GET /api/endpoint/install/package/:platform` (public while the agents are on): the binary.
pub async fn package(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(p) = platform(&id) else { return not_available() };
    if let Some(refused) = gate(&ctx, peer, &headers).await {
        return refused;
    }
    let path = package_path(&ctx.settings.project_root, p);
    let Some(len) = tokio::fs::metadata(&path).await.ok().filter(|m| m.is_file() && m.len() > 0 && m.len() <= MAX_PACKAGE_BYTES).map(|m| m.len()) else {
        return not_available();
    };
    let Ok(file) = tokio::fs::File::open(&path).await else { return not_available() };
    let mut response = Body::from_stream(tokio_util::io::ReaderStream::new(file)).into_response();
    let h = response.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", p.file)) {
        h.insert(header::CONTENT_DISPOSITION, value);
    }
    response
}

/// `GET /api/endpoint/install/package/:platform/sha256` (public while the agents are on):
/// `<hex>  <file>` like `sha256sum` prints it.
pub async fn package_sha256(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(p) = platform(&id) else { return not_available() };
    if let Some(refused) = gate(&ctx, peer, &headers).await {
        return refused;
    }
    match package_info_async(ctx.settings.project_root.clone(), p).await {
        Some((_, sha)) => text(format!("{sha}  {}\n", p.file), "text/plain; charset=utf-8", None),
        None => not_available(),
    }
}

/// `GET /api/endpoint/agents/install-packages` (Admin): which packages this server can hand out.
pub async fn packages(State(ctx): State<AppContext>) -> Response {
    let mut list = Vec::new();
    for p in PLATFORMS {
        let info = package_info_async(ctx.settings.project_root.clone(), p).await;
        list.push(json!({
            "platform": p.id,
            "os": p.os,
            "file": p.file,
            "available": info.is_some(),
            "size": info.as_ref().map(|(len, _)| *len),
            "sha256": info.map(|(_, sha)| sha),
        }));
    }
    let ca = ca_for_request(ctx.settings.project_root.clone()).await;
    let ca = json!({ "available": ca.is_some(), "file": "omnia-ca.pem", "sha256": ca.map(|(_, sha)| sha) });
    Json(json!({ "status": "success", "packages": list, "ca": ca })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_get_on_the_exact_install_paths_is_public() {
        assert!(is_public(&Method::GET, SCRIPT_LINUX_PATH));
        assert!(is_public(&Method::GET, SCRIPT_WINDOWS_PATH));
        assert!(is_public(&Method::GET, CA_PATH));
        assert!(!is_public(&Method::POST, CA_PATH));
        assert!(is_public(&Method::GET, "/api/endpoint/install/package/windows-x86_64"));
        assert!(is_public(&Method::GET, "/api/endpoint/install/package/linux-x86_64/sha256"));
        assert!(!is_public(&Method::POST, SCRIPT_LINUX_PATH));
        assert!(!is_public(&Method::GET, "/api/endpoint/install/package/../../data"));
        assert!(!is_public(&Method::GET, "/api/endpoint/install/package/macos-arm64"));
        assert!(!is_public(&Method::GET, "/api/endpoint/install/other.sh"));
        assert!(!is_public(&Method::GET, "/api/endpoint/agents/install-packages"));
    }

    #[test]
    fn hosts_that_could_break_a_script_are_refused() {
        for good in ["omnia.local", "192.168.1.10:8000", "[fd00::1]:8000", "[::1]", "localhost", "a-b.example.org:443"] {
            assert!(valid_host(good), "{good}");
        }
        for bad in ["", "x'y", "a b", "evil$(id)", "h:0", "h:99999", "h:", "[zz]", "[::1]x", "-a.b", "a..b", "a\"b", "a;b", "a`b", "[::1]:"] {
            assert!(!valid_host(bad), "{bad}");
        }
    }

    #[test]
    fn https_only_when_a_trusted_proxy_says_so_or_on_omnias_own_tls() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("omnia.lan:8000"));
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert_eq!(url_for(&headers, false, false).as_deref(), Some("http://omnia.lan:8000"));
        assert_eq!(url_for(&headers, true, false).as_deref(), Some("https://omnia.lan:8000"));
        assert_eq!(url_for(&HeaderMap::from_iter([(header::HOST, HeaderValue::from_static("10.0.0.1:8000"))]), false, true).as_deref(), Some("https://10.0.0.1:8000"));
        // no trusted proxy configured in the lib tests: a loopback peer is a local process, not the proxy
        assert_eq!(server_url("127.0.0.1".parse().unwrap(), &headers).as_deref(), Some("http://omnia.lan:8000"));
        assert_eq!(server_url("10.0.0.5".parse().unwrap(), &headers).as_deref(), Some("http://omnia.lan:8000"));
        headers.insert(header::HOST, HeaderValue::from_static("bad'host"));
        assert_eq!(url_for(&headers, true, true), None);
    }

    #[test]
    fn templates_carry_only_checked_values() {
        let key = "a".repeat(64);
        let sha = "b".repeat(64);
        for template in [LINUX_TEMPLATE, WINDOWS_TEMPLATE] {
            let ca = "c".repeat(64);
            let script = render_script(template, "https://10.0.0.1", &key, &sha, &ca, "x").unwrap();
            assert!(!script.contains("@@"), "every placeholder replaced");
            assert!(script.contains(&key) && script.contains(&sha) && script.contains(&ca) && script.contains("https://10.0.0.1"));
            assert!(render_script(template, "http://10.0.0.1:8000", &key, &sha, "", "x").is_some(), "no CA file: empty fingerprint");
            assert!(render_script(template, "http://x'y", &key, &sha, "", "x").is_none());
            assert!(render_script(template, "http://x", "nothex", &sha, "", "x").is_none());
            assert!(render_script(template, "https://x", &key, &sha, "c'", "x").is_none());
        }
    }

    /// The Windows script runs inside `& ([scriptblock]::Create((irm ...)))` in the Admin's window:
    /// an `exit` would close that window, so errors are thrown; Windows PowerShell 5.1 reads it as
    /// ASCII; the param block comes first; brackets balance (no pwsh here to parse it).
    #[test]
    fn the_windows_template_suits_a_scriptblock() {
        assert!(WINDOWS_TEMPLATE.is_ascii());
        assert!(!WINDOWS_TEMPLATE.lines().any(|l| l.trim_start().to_ascii_lowercase().starts_with("exit")));
        let code = WINDOWS_TEMPLATE.split("#>").nth(1).unwrap();
        assert!(code.trim_start().starts_with("param("));
        for (open, close) in [('{', '}'), ('(', ')'), ('[', ']')] {
            assert_eq!(code.matches(open).count(), code.matches(close).count(), "{open}{close}");
        }
        assert!(LINUX_TEMPLATE.is_ascii() && LINUX_TEMPLATE.trim_end().ends_with("main \"$@\""), "the shell reads the whole script first");
    }

    #[test]
    fn the_rate_limit_counts_per_address() {
        let ip: IpAddr = "10.250.0.1".parse().unwrap();
        let minute = 7;
        for _ in 0..PER_IP_PER_MINUTE {
            assert!(allowed_at(ip, false, minute));
        }
        assert!(!allowed_at(ip, false, minute));
        assert!(allowed_at("10.250.0.2".parse().unwrap(), false, minute), "another address is not blocked");
        assert!(allowed_at(ip, false, minute + 1), "a new minute starts afresh");
    }

    /// Session 20b-w: the Windows script keeps to its two folders, numbers every step, writes its
    /// uninstaller, changes no firewall, network or policy setting and reports an error as one line.
    #[test]
    fn the_windows_script_is_simple_and_tidy() {
        let w = WINDOWS_TEMPLATE;
        assert!(w.contains("Join-Path $env:ProgramFiles 'Omnia Agent'") && w.contains("Join-Path $env:ProgramData 'Omnia Agent'"));
        assert!(w.contains("$Steps = 8"));
        for n in 1..=8 {
            assert!(w.contains(&format!("Step {n} ")), "step {n} is printed");
        }
        assert!(!w.contains("Step 9 "));
        for changed in ["netsh", "NetFirewall", "Set-ExecutionPolicy", "Set-ItemProperty", "New-ItemProperty", "reg.exe", "Set-NetConnectionProfile", "Add-MpPreference"] {
            assert!(!w.contains(changed), "{changed}: nothing but the agent's folders, service and Event Log source");
        }
        // the uninstaller removes exactly what the installer adds
        assert!(w.contains("uninstall.ps1") && w.contains("CreateEventSource($ServiceName, 'Application')") && w.contains("DeleteEventSource('OmniaAgent')"));
        assert!(w.contains("Remove-Item -LiteralPath $data -Recurse -Force") && w.contains("Remove-Item -LiteralPath $target -Recurse -Force"));
        // an error is one readable line, the pasted window stays open
        assert!(w.contains("Write-Host \"Omnia agent NOT installed: $Failure\" -ForegroundColor Red"));
        assert!(!w.contains("Write-Error") && !w.contains("ScriptStackTrace"));
        // an earlier agent's folders: only its own files go (an Omnia server may share C:\ProgramData\Omnia)
        for name in ["agent.json", "agent.token", "ca.pem", "rules.bundle.json", "fim.snapshot.json", "eventlog.cursor.json", "agent.log", "queue"] {
            assert!(w.contains(&format!("'{name}'")), "{name}");
        }
        assert!(!w.contains("Remove-Item -LiteralPath $legacyData -Recurse"));
    }

    /// Windows Server 2025 test 2026-11-18: icacls printed its raw error line ("agent.log: Accesso
    /// negato.") for a file it then repaired, and the script said nothing about the repair. The
    /// Windows tools of step 6 run quietly (their exit code still stops the install), and every file
    /// unreadable before the repair gets one line after it.
    #[test]
    fn the_windows_folder_repair_is_quiet_and_told_once() {
        let w = WINDOWS_TEMPLATE;
        assert!(!w.contains("& icacls.exe") && !w.contains("& takeown.exe"), "every icacls/takeown run goes through Invoke-Quiet");
        assert_eq!(w.matches("Invoke-Quiet icacls.exe").count(), 4);
        assert_eq!(w.matches("Invoke-Quiet takeown.exe").count(), 1);
        // the error lines are swallowed with 'Continue' in the helper only (5.1 would throw under 'Stop')
        let helper = w.split("function Invoke-Quiet").nth(1).unwrap().split("\n}").next().unwrap();
        assert!(helper.contains("$ErrorActionPreference = 'Continue'") && helper.contains("& $Exe @Arguments 2>&1 | Out-Null"), "{helper}");
        for failure in ["the owner of $data could not be set.", "the permissions of $data could not be set.", "the permissions of the files in $data could not be set."] {
            assert!(w.contains(&format!("if ($LASTEXITCODE -ne 0) {{ Fail \"{failure}\" }}")), "{failure}");
        }
        // unreadable files are listed before the first icacls and told after the repair loop
        let locked = w.find("$locked = @(").unwrap();
        let setowner = w.find("'/setowner'").unwrap();
        let told = w.find("Say \"$($f.Name): permissions repaired\"").unwrap();
        let stays = w.find("stays unreadable").unwrap();
        assert!(locked < setowner && stays < told, "noted before, told after");
        assert_eq!(w.matches("permissions repaired").count(), 1, "one line per file");
    }

    /// Seen on a Windows test PC: an antivirus scanning HTTPS replaces Omnia's certificate. The
    /// pinned download still refuses it, and the script says why in its one red line (the class is
    /// OmniaTls2: a window that ran the old command still holds a different `OmniaTls`).
    #[test]
    fn the_windows_download_explains_a_refused_certificate() {
        let w = WINDOWS_TEMPLATE;
        assert!(!w.contains("[OmniaTls]") && !w.contains("'OmniaTls'"), "the old class name is never used");
        assert!(w.contains("if (-not ('OmniaTls2' -as [type])) { Add-Type -IgnoreWarnings -TypeDefinition $OmniaTlsSource }"));
        assert!(w.contains("public static class OmniaTls2{public static string Refused{get;private set;}"));
        assert!(w.contains("The connection to Omnia is intercepted by another program (certificate issued by ") && w.contains(" does not match Omnia"));
        let pinned = w.find("if ($caForDownload -and ('OmniaTls2' -as [type]) -and [OmniaTls2]::Refused) {").expect("the pinned refusal is read");
        let refused = w.find("Fail ([OmniaTls2]::Refused)").expect("a refusal is its own Fail line");
        let generic = w.find("Fail \"download from $OmniaUrl failed").unwrap();
        assert!(pinned < refused && refused < generic);
    }

    /// Seen on a Windows 11 Home test PC with an HTTPS-scanning antivirus: a certificate refused while downloading or
    /// enrolling ends in one line naming the issuer seen and what to do (antivirus exception, a new
    /// Administrator window, the same command again). No certificate check is ever switched off.
    #[test]
    fn the_windows_script_explains_an_intercepting_antivirus() {
        let w = WINDOWS_TEMPLATE;
        let advice = "An antivirus with HTTPS scanning (Avast, AVG, Kaspersky, ESET, Bitdefender...) or a proxy may be intercepting the connection: add $site/* to its exceptions, close this window, open PowerShell again as Administrator and run the command again.";
        assert!(w.contains(advice));
        assert!(w.contains("the certificate presented for $site is not Omnia's$by.") && w.contains("$by = \" (certificate issued by '$Issuer')\""));
        // the pinned download: the issuer comes from OmniaTls2's refusal, whose wording is matched
        assert!(w.contains("[OmniaTls2]::Refused -match \"intercepted by another program \\(certificate issued by '(.*)'\\)\") { Fail (Get-CertificateAdvice $Matches[1] 'Nothing was installed.') }"));
        assert!(w.contains("The connection to Omnia is intercepted by another program (certificate issued by \"+q+top.Issuer+q+\")"));
        // the store-checked download and the enrolment (the agent's stderr is read, not thrown)
        assert!(w.contains("if (Test-TlsFailure $_.Exception) { Fail (Get-CertificateAdvice '' 'Nothing was installed.') }"));
        assert!(w.contains("$enrolOutput = @(& $installed @enrolArgs 2>&1 | ForEach-Object { \"$_\" })"));
        assert!(w.contains("-match 'certificate|UnknownIssuer|handshake') { Fail (Get-CertificateAdvice '' 'The agent is installed but not enrolled.') }"));
        let relaxed = w.find("$ErrorActionPreference = 'Continue'").unwrap();
        let restored = w[relaxed..].find("$ErrorActionPreference = 'Stop'").expect("Stop is restored in the finally block");
        assert!(w[relaxed..relaxed + restored].contains("} finally {"));
        // the probe reads the issuer and refuses every certificate
        assert!(w.contains("if ($cert) { $seen.Issuer = $cert.Issuer }; $false }.GetNewClosure()"));
        for disabled in ["{ $true }", "$true }.GetNewClosure", "SkipCertificateCheck", "CertificatePolicy", "TrustAllCerts", "ServerCertificateValidationCallback =", "::GetUnverified("] {
            assert!(!w.contains(disabled), "{disabled}: no certificate check is switched off");
        }
    }

    /// Debian 13 / Rocky 9 tests 2026-11-18: after a reboot the agent started before the network;
    /// a minimal Debian has wget but no curl.
    #[test]
    fn the_linux_service_waits_for_the_network_and_downloads_work_with_wget() {
        let l = LINUX_TEMPLATE;
        assert!(l.contains("[Unit]\nDescription=") && l.contains("\nAfter=network-online.target\nWants=network-online.target\n"));
        assert!(l.contains("depend() {\n    need net\n    after net-online firewall\n}"), "OpenRC");
        // every way of downloading the package has its wget twin, the CA-checked one included
        assert!(l.contains("curl -fsS --cacert \"$CA\" -o \"$DOWNLOADED\"") && l.contains("wget -q --ca-certificate=\"$CA\" -O \"$DOWNLOADED\""));
        assert!(l.contains("curl -fsS -o \"$DOWNLOADED\"") && l.contains("wget -q -O \"$DOWNLOADED\""));
        assert!(l.contains("fail \"neither curl nor wget found\""));
        assert!(!l.contains("--no-check-certificate") && !l.contains("curl -fsSk"), "the script itself never skips the TLS check");
    }

    /// The removal helper the Linux script leaves (heredoc UNINSTALL_EOF in install.sh.tmpl).
    #[cfg(unix)]
    fn linux_uninstaller() -> &'static str {
        let start = LINUX_TEMPLATE.find("<<'UNINSTALL_EOF'\n").unwrap() + "<<'UNINSTALL_EOF'\n".len();
        let len = LINUX_TEMPLATE[start..].find("\nUNINSTALL_EOF\n").unwrap();
        &LINUX_TEMPLATE[start..start + len + 1]
    }

    /// Debian test 2026-11-18: the long `systemctl disable --now ... && rm -rf ...` line was
    /// mistyped. The script now prints one short command for a root-only helper that removes what
    /// the remote uninstall removes (remote.rs uninstall_plan): service, program, three folders.
    #[cfg(unix)]
    #[test]
    fn the_linux_script_leaves_a_short_uninstall_command() {
        let l = LINUX_TEMPLATE;
        assert!(l.contains("UNINSTALLER=\"/usr/local/lib/omnia-agent/uninstall.sh\"") && l.contains("[ -n \"$PREFIX\" ] || write_uninstaller \"$UNINSTALLER\""));
        assert!(l.contains("chmod 700 \"$1\""), "root only");
        let done = &l[l.find("done_message() {").unwrap()..];
        let done = &done[..done.find("\n}").unwrap()];
        assert!(done.find("Endpoint > Details > Uninstall at the next contact").unwrap() < done.find("sh $UNINSTALLER").unwrap(), "Omnia first");
        assert!(!l.contains("rm -rf $LINK"), "the long line is gone");
        assert_eq!(l.matches("    done_message\n").count() + l.matches("\ndone_message\n").count(), 2, "systemd and OpenRC");

        let u = linux_uninstaller();
        assert!(u.starts_with("#!/bin/sh\n") && u.contains("[ \"$(id -u)\" = 0 ] ||"));
        assert!(u.contains("systemctl disable --now omnia-agent.service") && u.contains("rc-service omnia-agent stop") && u.contains("rc-update del omnia-agent default"));
        // run with stubs only (rm and systemctl record their arguments; nothing is deleted)
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("omnia-uninstaller-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("log");
        let stub = |name: &str, body: &str| {
            let path = dir.join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        for name in ["rm", "systemctl", "rc-service", "rc-update"] {
            stub(name, &format!("echo \"{name} $*\" >> '{}'", log.display()));
        }
        std::fs::write(dir.join("uninstall.sh"), u).unwrap();
        let sh = ["/usr/bin/sh", "/bin/sh"].into_iter().find(|p| std::path::Path::new(p).is_file()).unwrap();
        let run = || std::process::Command::new(sh).arg(dir.join("uninstall.sh")).env_clear().env("PATH", &dir).output().unwrap();
        stub("id", "echo 1000");
        let out = run();
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stderr).contains("run this as root") && !log.exists(), "nothing done without root");
        stub("id", "echo 0");
        let out = run();
        assert!(out.status.success(), "{out:?}");
        let done = std::fs::read_to_string(&log).unwrap();
        assert!(done.contains("rm -f /usr/local/bin/omnia-agent /usr/local/bin/omnia-agent.sig /etc/systemd/system/omnia-agent.service /etc/init.d/omnia-agent"), "{done}");
        assert!(done.contains("rm -rf /var/lib/omnia-agent /etc/omnia-agent /usr/local/lib/omnia-agent"), "{done}");
        if std::path::Path::new("/run/systemd/system").is_dir() {
            assert!(done.contains("systemctl disable --now omnia-agent.service") && done.contains("systemctl daemon-reload"), "{done}");
        }
        assert!(String::from_utf8_lossy(&out.stdout).contains("Omnia agent removed from this computer"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
