// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The static frontend, served by Rust as Python serves it in src/main.py:
//! `app.mount("/", StaticFiles(directory=web, html=True))`, behind the same request
//! pipeline (scanner-probe detection, WAF, security headers, GZip, CORS). `/docs/...` is an
//! ordinary path of `frontend/`.
//!
//! Rust always serves them (the old `OMNIA_SERVE_STATIC=python` is read as `rust`, see
//! legacy_switches.rs). An `/api/...` or `/ws/...` path no route claims is a 404 JSON, never
//! a static file and never forwarded.
//!
//! Behaviour copied from Starlette 1.6 (`StaticFiles`, `FileResponse`): GET and HEAD only
//! (405 otherwise); the path is percent-decoded, split on `/` and normalised like
//! `os.path.normpath`; whatever resolves (symlinks included) outside the directory is not
//! found; a directory serves its `index.html`, after a 307 to the URL with a trailing `/`;
//! a missing file gets `404.html` if the directory has one, `{"detail":"Not Found"}`
//! otherwise; `ETag` (MD5 of "mtime-size") and `Last-Modified` with 304 answers; byte
//! ranges, single and multipart.

use crate::context::AppContext;
use crate::{firewall, gzip, mime_types};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::Router;
use md5::{Digest, Md5};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use std::fs::Metadata;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tower::ServiceExt;

pub const MODE_ENV: &str = "OMNIA_SERVE_STATIC";
/// `FileResponse.chunk_size`: files from this size are streamed.
const CHUNK_SIZE: u64 = 64 * 1024;
/// `FileResponse.max_ranges`: with more ranges the whole file is sent.
const MAX_RANGES: usize = 100;
/// `quote(url, safe=":/%#?=@[]!$&'()*+,;")` of `RedirectResponse`: what it escapes.
const REDIRECT_ESCAPED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'_').remove(b'.').remove(b'-').remove(b'~')
    .remove(b':').remove(b'/').remove(b'%').remove(b'#').remove(b'?').remove(b'=').remove(b'@')
    .remove(b'[').remove(b']').remove(b'!').remove(b'$').remove(b'&').remove(b'\'').remove(b'(')
    .remove(b')').remove(b'*').remove(b'+').remove(b',').remove(b';');

/// API and WebSocket paths: an unknown one is a 404 JSON, not looked up among the static files.
fn is_api_path(path: &str) -> bool {
    path == "/api" || path.starts_with("/api/") || path.starts_with("/ws/")
}

/// The mounted directory; as in Python, a directory missing at startup is not mounted.
struct Mounts {
    web: Option<PathBuf>,
    /// The user's logo files (`branding::DIR`), answered at `assets/<name>` (kept across updates).
    branding: PathBuf,
}

impl Mounts {
    fn new(web_dir: &Path, project_root: &Path) -> Self {
        Self { web: web_dir.is_dir().then(|| web_dir.to_path_buf()), branding: project_root.join(crate::branding::DIR) }
    }
}

/// Everything no route claims: the static files, and a 404 JSON for unknown `/api/...` paths.
pub fn fallback(ctx: AppContext) -> Router {
    let mounts = Arc::new(Mounts::new(&ctx.settings.web_dir, &ctx.settings.project_root));
    tracing::info!("Static files served by Rust: web {:?}", mounts.web);
    // Python order, outermost first: probe detection + WAF + security headers, GZip, CORS
    let stack = |router: Router| {
        router
            .layer(crate::app::cors(&ctx.settings))
            .layer(from_fn(gzip::vary_origin))
            .layer(from_fn(gzip::compress))
            .layer(from_fn_with_state(ctx.clone(), firewall::request_guard))
    };
    let site = stack(Router::new().fallback(serve).with_state(mounts));
    // an unknown /api/... path is FastAPI's 404, behind the same pipeline
    let not_found = stack(Router::new().fallback(|| async { json_error(StatusCode::NOT_FOUND, "Not Found") }));
    Router::new().fallback(move |req: Request| {
        let target = if is_api_path(req.uri().path()) { not_found.clone() } else { site.clone() };
        async move { target.oneshot(req).await.unwrap_or_else(|never| match never {}) }
    })
}

fn json_error(status: StatusCode, detail: &str) -> Response {
    let body = serde_json::json!({ "detail": detail }).to_string();
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

fn plain_text(status: StatusCode, text: &'static str) -> Response {
    (status, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], text).into_response()
}

/// `os.path.normpath(os.path.join(*route_path.split("/")))`: always relative, "." when empty.
fn normpath(route_path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in route_path.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|p| *p != "..") => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    if parts.is_empty() { ".".to_string() } else { parts.join("/") }
}

enum Lookup {
    Found(PathBuf, Metadata),
    Missing,
    /// PermissionError: Starlette answers 401
    Denied,
    Failed,
}

fn classify(error: &std::io::Error) -> Lookup {
    const ENOTDIR: i32 = 20;
    // the errno numbers differ between Linux and macOS
    #[cfg(target_os = "macos")]
    const ENAMETOOLONG: i32 = 63;
    #[cfg(not(target_os = "macos"))]
    const ENAMETOOLONG: i32 = 36;
    match (error.kind(), error.raw_os_error()) {
        (std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidInput, _) => Lookup::Missing,
        (_, Some(ENOTDIR | ENAMETOOLONG)) => Lookup::Missing,
        (std::io::ErrorKind::PermissionDenied, _) => Lookup::Denied,
        _ => Lookup::Failed,
    }
}

/// `StaticFiles.lookup_path` with `follow_symlink=False`.
fn lookup(directory: &Path, path: &str) -> Lookup {
    if path.starts_with('/') || path.starts_with('\\') {
        return Lookup::Missing;
    }
    let Ok(root) = std::fs::canonicalize(directory) else { return Lookup::Missing };
    let full = match std::fs::canonicalize(directory.join(path)) {
        Ok(full) => full,
        Err(e) => return classify(&e),
    };
    if !full.starts_with(&root) {
        return Lookup::Missing;
    }
    match std::fs::metadata(&full) {
        Ok(meta) => Lookup::Found(full, meta),
        Err(e) => classify(&e),
    }
}

async fn lookup_async(directory: PathBuf, path: String) -> Lookup {
    tokio::task::spawn_blocking(move || lookup(&directory, &path)).await.unwrap_or(Lookup::Failed)
}

/// `str(st_mtime)`: the float Python builds from the seconds and nanoseconds.
#[cfg(unix)]
fn mtime_float(meta: &Metadata) -> f64 {
    use std::os::unix::fs::MetadataExt;
    meta.mtime() as f64 + meta.mtime_nsec() as f64 * 1e-9
}

/// Other systems: the same seconds-plus-fraction value from the portable modification time.
#[cfg(not(unix))]
fn mtime_float(meta: &Metadata) -> f64 {
    let since = |t: std::time::SystemTime| t.duration_since(UNIX_EPOCH).map(|d| d.as_secs() as f64 + d.subsec_nanos() as f64 * 1e-9);
    meta.modified().ok().and_then(|t| since(t).ok()).unwrap_or(0.0)
}

struct FileInfo {
    path: PathBuf,
    size: u64,
    content_type: String,
    last_modified: String,
    etag: String,
}

impl FileInfo {
    fn new(path: PathBuf, meta: &Metadata) -> Self {
        let mtime = mtime_float(meta);
        let digest = Md5::digest(format!("{}-{}", crate::py_compat::float_repr(mtime), meta.len()).as_bytes());
        let seconds = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64);
        let last_modified = chrono::DateTime::from_timestamp(seconds, 0)
            .map(|t| t.format("%a, %d %b %Y %H:%M:%S GMT").to_string())
            .unwrap_or_default();
        Self {
            content_type: mime_types::content_type(&path),
            path,
            size: meta.len(),
            last_modified,
            etag: format!("\"{}\"", hex::encode(digest)),
        }
    }

    fn headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        let mut set = |name: header::HeaderName, value: &str| {
            if let Ok(value) = HeaderValue::from_str(value) {
                headers.insert(name, value);
            }
        };
        set(header::CONTENT_TYPE, &self.content_type);
        set(header::ACCEPT_RANGES, "bytes");
        set(header::CONTENT_LENGTH, &self.size.to_string());
        set(header::LAST_MODIFIED, &self.last_modified);
        set(header::ETAG, &self.etag);
        headers
    }
}

/// `email.utils.parsedate` compared as Python compares the tuples: wall-clock time, zone ignored.
fn parse_http_date(value: &str) -> Option<chrono::NaiveDateTime> {
    let value = value.trim();
    chrono::DateTime::parse_from_rfc2822(value)
        .map(|t| t.naive_local())
        .or_else(|_| chrono::NaiveDateTime::parse_from_str(value, "%a, %d %b %Y %H:%M:%S GMT"))
        .ok()
}

/// `StaticFiles.is_not_modified`
fn is_not_modified(file: &FileInfo, request: &HeaderMap) -> bool {
    if let Some(if_none_match) = request.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()).filter(|v| !v.is_empty()) {
        return if_none_match.split(',').any(|tag| { let tag = tag.trim(); tag.strip_prefix("W/").unwrap_or(tag) == file.etag });
    }
    let since = request.get(header::IF_MODIFIED_SINCE).and_then(|v| v.to_str().ok()).and_then(parse_http_date);
    matches!((since, parse_http_date(&file.last_modified)), (Some(since), Some(modified)) if since >= modified)
}

enum RangeError {
    Malformed(&'static str),
    NotSatisfiable,
}

/// Python's `int()` for the digits of a range bound.
fn py_int(text: &str) -> Option<i64> {
    text.parse().ok()
}

/// `FileResponse._parse_range_header`; `Ok(empty)` sends the whole file.
fn parse_ranges(http_range: &str, size: u64) -> Result<Vec<(u64, u64)>, RangeError> {
    let size = size as i64;
    let Some((units, spec)) = http_range.split_once('=') else { return Err(RangeError::Malformed("Malformed range header.")) };
    if units.trim().to_lowercase() != "bytes" {
        return Err(RangeError::Malformed("Only support bytes range"));
    }
    if spec.matches(',').count() + 1 > MAX_RANGES {
        return Ok(Vec::new());
    }
    let mut ranges: Vec<(i64, i64)> = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        let Some((start_text, end_text)) = part.split_once('-').filter(|_| !part.is_empty() && part != "-") else { continue };
        let (start_text, end_text) = (start_text.trim(), end_text.trim());
        let start = if start_text.is_empty() { py_int(end_text).map(|e| (size - e).max(0)) } else { py_int(start_text) };
        let Some(start) = start else { continue };
        let end = if !start_text.is_empty() && !end_text.is_empty() {
            match py_int(end_text) {
                Some(e) if e < size => e + 1,
                Some(_) => size,
                None => continue,
            }
        } else {
            size
        };
        ranges.push((start, end));
    }
    if ranges.is_empty() {
        return Err(RangeError::Malformed("Range header: range must be requested"));
    }
    if ranges.iter().any(|(start, _)| !(0..size).contains(start)) {
        return Err(RangeError::NotSatisfiable);
    }
    if ranges.iter().any(|(start, end)| start >= end) {
        return Err(RangeError::Malformed("Range header: start must be less than end"));
    }
    if ranges.len() > 1 {
        ranges.sort();
        let mut merged: Vec<(i64, i64)> = vec![ranges[0]];
        for &(start, end) in &ranges[1..] {
            let last = merged.last_mut().expect("never empty");
            if start <= last.1 {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        ranges = merged;
    }
    Ok(ranges.into_iter().map(|(s, e)| (s as u64, e as u64)).collect())
}

async fn read_span(path: &Path, start: u64, len: u64) -> std::io::Result<Vec<u8>> {
    let mut file = tokio::fs::File::open(path).await?;
    file.seek(SeekFrom::Start(start)).await?;
    let mut buf = Vec::with_capacity(len as usize);
    file.take(len).read_to_end(&mut buf).await?;
    Ok(buf)
}

/// `FileResponse.__call__`: the whole file, one range or several.
async fn file_response(file: FileInfo, status: StatusCode, request: &HeaderMap, head: bool) -> Response {
    let mut headers = file.headers();
    let http_range = request.get(header::RANGE).and_then(|v| v.to_str().ok());
    let if_range = request.get(header::IF_RANGE).and_then(|v| v.to_str().ok());
    let use_range = http_range.is_some() && if_range.is_none_or(|v| v == file.last_modified || v == file.etag);
    let ranges = match http_range.filter(|_| use_range).map(|r| parse_ranges(r, file.size)) {
        None => Vec::new(),
        Some(Ok(ranges)) => ranges,
        Some(Err(RangeError::Malformed(text))) => return plain_text(StatusCode::BAD_REQUEST, text),
        Some(Err(RangeError::NotSatisfiable)) => {
            let mut res = plain_text(StatusCode::RANGE_NOT_SATISFIABLE, "");
            if let Ok(value) = HeaderValue::from_str(&format!("bytes */{}", file.size)) {
                res.headers_mut().insert(header::CONTENT_RANGE, value);
            }
            return res;
        }
    };
    let failed = |_| crate::py_compat::internal_server_error();
    match ranges.as_slice() {
        [] => {
            let body = if head {
                Body::empty()
            } else if file.size < CHUNK_SIZE {
                match tokio::fs::read(&file.path).await {
                    Ok(bytes) => Body::from(bytes),
                    Err(e) => return failed(e),
                }
            } else {
                match tokio::fs::File::open(&file.path).await {
                    Ok(f) => Body::from_stream(tokio_util::io::ReaderStream::with_capacity(f, CHUNK_SIZE as usize)),
                    Err(e) => return failed(e),
                }
            };
            let mut res = (status, headers, body).into_response();
            if !head && file.size >= CHUNK_SIZE {
                res.extensions_mut().insert(gzip::Streamed);
            }
            res
        }
        [(start, end)] => {
            let (start, end) = (*start, *end);
            if let Ok(value) = HeaderValue::from_str(&format!("bytes {start}-{}/{}", end - 1, file.size)) {
                headers.insert(header::CONTENT_RANGE, value);
            }
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from(end - start));
            let body = if head {
                Body::empty()
            } else {
                match tokio::fs::File::open(&file.path).await {
                    Ok(mut f) => {
                        if let Err(e) = f.seek(SeekFrom::Start(start)).await {
                            return failed(e);
                        }
                        Body::from_stream(tokio_util::io::ReaderStream::with_capacity(f.take(end - start), CHUNK_SIZE as usize))
                    }
                    Err(e) => return failed(e),
                }
            };
            (StatusCode::PARTIAL_CONTENT, headers, body).into_response()
        }
        ranges => {
            let boundary = hex::encode(rand::random::<[u8; 13]>());
            let mut body = Vec::new();
            for &(start, end) in ranges {
                body.extend_from_slice(
                    format!(
                        "--{boundary}\r\nContent-Type: {}\r\nContent-Range: bytes {start}-{}/{}\r\n\r\n",
                        file.content_type,
                        end - 1,
                        file.size
                    )
                    .as_bytes(),
                );
                match read_span(&file.path, start, end - start).await {
                    Ok(bytes) => body.extend_from_slice(&bytes),
                    Err(e) => return failed(e),
                }
                body.extend_from_slice(b"\r\n");
            }
            body.extend_from_slice(format!("--{boundary}--").as_bytes());
            if let Ok(value) = HeaderValue::from_str(&format!("multipart/byteranges; boundary={boundary}")) {
                headers.insert(header::CONTENT_TYPE, value);
            }
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
            let body = if head { Body::empty() } else { Body::from(body) };
            (StatusCode::PARTIAL_CONTENT, headers, body).into_response()
        }
    }
}

/// `RedirectResponse(url + "/")` built from the request as `URL(scope=scope)` does.
fn directory_redirect(decoded_path: &str, request: &Request) -> Response {
    let host = request.headers().get(header::HOST).and_then(|v| v.to_str().ok()).filter(|h| valid_host(h));
    let query = request.uri().query().map(|q| format!("?{q}")).unwrap_or_default();
    let url = match host {
        Some(host) => format!("http://{host}{decoded_path}/{query}"),
        None => format!("{decoded_path}/{query}"),
    };
    let location = utf8_percent_encode(&url, REDIRECT_ESCAPED).to_string();
    let mut res = StatusCode::TEMPORARY_REDIRECT.into_response();
    if let Ok(value) = HeaderValue::from_str(&location) {
        res.headers_mut().insert(header::LOCATION, value);
    }
    res.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from(0));
    res
}

/// Starlette's `_HOST_RE`: a host name, IPv4 or bracketed IPv6, with an optional port.
fn valid_host(host: &str) -> bool {
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) if !name.ends_with(':') && (!name.contains(':') || name.ends_with(']')) => (name, Some(port)),
        _ => (host, None),
    };
    let port_ok = port.is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    let name_ok = if let Some(inner) = name.strip_prefix('[').and_then(|n| n.strip_suffix(']')) {
        inner.contains(':') && inner.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
    } else {
        !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    };
    port_ok && name_ok
}

async fn serve(State(mounts): State<Arc<Mounts>>, request: Request) -> Response {
    let decoded = percent_decode_str(request.uri().path()).decode_utf8_lossy().into_owned();
    let Some(directory) = mounts.web.clone() else {
        return json_error(StatusCode::NOT_FOUND, "Not Found");
    };
    let head = request.method() == Method::HEAD;
    if request.method() != Method::GET && !head {
        return json_error(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
    }
    let path = normpath(&decoded);
    let branded = path.strip_prefix("assets/").filter(|name| crate::branding::SERVED_FILES.contains(name));
    let (directory, path) = match branded {
        Some(name) if mounts.branding.join(name).is_file() => (mounts.branding.clone(), name.to_string()),
        _ => (directory, path),
    };
    match lookup_async(directory.clone(), path.clone()).await {
        Lookup::Found(full, meta) if meta.is_file() => {
            let file = FileInfo::new(full, &meta);
            if is_not_modified(&file, request.headers()) {
                let mut res = StatusCode::NOT_MODIFIED.into_response();
                if let Ok(value) = HeaderValue::from_str(&file.etag) {
                    res.headers_mut().insert(header::ETAG, value);
                }
                return res;
            }
            return file_response(file, StatusCode::OK, request.headers(), head).await;
        }
        Lookup::Found(_, meta) if meta.is_dir() => {
            if let Lookup::Found(full, meta) = lookup_async(directory.clone(), format!("{path}/index.html")).await {
                if meta.is_file() {
                    if !decoded.ends_with('/') {
                        return directory_redirect(&decoded, &request);
                    }
                    let file = FileInfo::new(full, &meta);
                    if is_not_modified(&file, request.headers()) {
                        let mut res = StatusCode::NOT_MODIFIED.into_response();
                        if let Ok(value) = HeaderValue::from_str(&file.etag) {
                            res.headers_mut().insert(header::ETAG, value);
                        }
                        return res;
                    }
                    return file_response(file, StatusCode::OK, request.headers(), head).await;
                }
            }
        }
        Lookup::Found(..) | Lookup::Missing => {}
        Lookup::Denied => return json_error(StatusCode::UNAUTHORIZED, "Unauthorized"),
        Lookup::Failed => return crate::py_compat::internal_server_error(),
    }
    if let Lookup::Found(full, meta) = lookup_async(directory, "404.html".to_string()).await {
        if meta.is_file() {
            return file_response(FileInfo::new(full, &meta), StatusCode::NOT_FOUND, request.headers(), head).await;
        }
    }
    json_error(StatusCode::NOT_FOUND, "Not Found")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_and_websocket_paths_are_not_static_files() {
        assert!(is_api_path("/api/ai/ask"));
        assert!(is_api_path("/api"));
        assert!(is_api_path("/ws/other"));
        assert!(!is_api_path("/openapi.json"));
        assert!(!is_api_path("/docs"));
        assert!(!is_api_path("/apix"));
        assert!(!is_api_path("/"));
    }

    // Expected values from os.path.normpath(os.path.join(*p.split("/")))
    #[test]
    fn normpath_matches_python() {
        let cases = [
            ("/", "."),
            ("/login.html", "login.html"),
            ("/js/../login.html", "login.html"),
            ("/../../etc/passwd", "../../etc/passwd"),
            ("/a/../../b", "../b"),
            ("//a//./b/", "a/b"),
            ("/..\\..\\x", "..\\..\\x"),
            ("/a/..", "."),
            ("/../a/../..", "../.."),
        ];
        for (input, expected) in cases {
            assert_eq!(normpath(input), expected, "{input}");
        }
    }

    #[test]
    fn lookup_stays_inside_the_directory() {
        let dir = std::env::temp_dir().join(format!("omnia-static-{}", std::process::id()));
        let web = dir.join("frontend");
        std::fs::create_dir_all(web.join("sub")).unwrap();
        std::fs::write(web.join("sub/index.html"), "x").unwrap();
        std::fs::write(dir.join("secret.txt"), "s").unwrap();
        // symbolic links need a privilege on Windows: the link case runs on Unix only
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("secret.txt"), web.join("link.txt")).unwrap();
        assert!(matches!(lookup(&web, "sub/index.html"), Lookup::Found(..)));
        assert!(matches!(lookup(&web, "../secret.txt"), Lookup::Missing));
        #[cfg(unix)]
        assert!(matches!(lookup(&web, "link.txt"), Lookup::Missing));
        assert!(matches!(lookup(&web, "\\etc"), Lookup::Missing));
        assert!(matches!(lookup(&web, "a\0b"), Lookup::Missing));
        assert!(matches!(lookup(&web, &"a".repeat(300)), Lookup::Missing));
        assert!(matches!(lookup(&web, "sub/index.html/x"), Lookup::Missing));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ranges_parse_like_starlette() {
        let ok = |r: &str| match parse_ranges(r, 100) {
            Ok(ranges) => ranges,
            Err(_) => panic!("{r}"),
        };
        assert_eq!(ok("bytes=0-9"), [(0, 10)]);
        assert_eq!(ok("bytes=90-"), [(90, 100)]);
        assert_eq!(ok("bytes=-10"), [(90, 100)]);
        assert_eq!(ok("bytes=0-999"), [(0, 100)]);
        assert_eq!(ok("BYTES = 5-6"), [(5, 7)]);
        assert_eq!(ok("bytes=20-29,0-9,5-12"), [(0, 13), (20, 30)]);
        assert_eq!(ok("bytes=0-1,x,-"), [(0, 2)]);
        assert!(ok(&format!("bytes={}", vec!["0-1"; 101].join(","))).is_empty());
        assert!(matches!(parse_ranges("bytes", 100), Err(RangeError::Malformed("Malformed range header."))));
        assert!(matches!(parse_ranges("items=0-1", 100), Err(RangeError::Malformed("Only support bytes range"))));
        assert!(matches!(parse_ranges("bytes=x-y", 100), Err(RangeError::Malformed("Range header: range must be requested"))));
        assert!(matches!(parse_ranges("bytes=100-", 100), Err(RangeError::NotSatisfiable)));
        assert!(matches!(parse_ranges("bytes=-0", 100), Err(RangeError::NotSatisfiable)));
        assert!(matches!(parse_ranges("bytes=9-3", 100), Err(RangeError::Malformed("Range header: start must be less than end"))));
    }

    #[test]
    fn host_header_check_matches_starlette() {
        for ok in ["localhost", "127.0.0.1:8000", "omnia.example-1.com", "[::1]:8000", "[fe80::1]"] {
            assert!(valid_host(ok), "{ok}");
        }
        for bad in ["", "a/b", "a b", "evil.com@x", "a:b", "::1", "host:"] {
            assert!(!valid_host(bad), "{bad}");
        }
    }
}
