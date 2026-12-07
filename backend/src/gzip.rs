// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Response compression (and the CORS `Vary`) as Starlette's `GZipMiddleware(minimum_size=1000)` does it in
//! src/main.py, for the responses Rust produces (the proxied ones arrive from Python
//! already compressed):
//! - a complete body under 1000 bytes is left alone;
//! - a complete body from 1000 bytes gets `Vary: Accept-Encoding`, and, when the request's
//!   `Accept-Encoding` contains "gzip", is compressed (level 9) with its `Content-Length`;
//! - a streamed body (size unknown, e.g. a static file from 64 KiB) always gets the `Vary`,
//!   and when compressed loses `Content-Length` and is flushed chunk by chunk;
//! - bodies that already have a `Content-Encoding`, 206 partial responses and the content
//!   types Starlette excludes (images, audio, video, archives, fonts, event streams) pass
//!   through untouched.

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::Request;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use flate2::write::GzEncoder;
use flate2::Compression;
use std::io::Write;
use std::pin::Pin;
use std::task::{Context, Poll};

const MINIMUM_SIZE: usize = 1000;
const LEVEL: u32 = 9;
/// Starlette compresses bodies from this size in a worker thread.
const THREAD_MINIMUM_SIZE: usize = 128 * 1024;
/// `FileResponse.chunk_size`
const FILE_CHUNK_SIZE: u64 = 64 * 1024;
/// `DEFAULT_EXCLUDED_CONTENT_TYPES` of Starlette's gzip middleware.
const EXCLUDED_CONTENT_TYPES: [&str; 13] = [
    "application/gzip",
    "application/x-gzip",
    "application/zip",
    "audio/*",
    "font/woff",
    "font/woff2",
    "image/avif",
    "image/gif",
    "image/jpeg",
    "image/png",
    "image/webp",
    "text/event-stream",
    "video/*",
];

/// Marks a response Starlette would have streamed although its size is known (a
/// `FileResponse` of 64 KiB or more sends its first chunk with `more_body`).
#[derive(Clone, Copy)]
pub struct Streamed;

fn is_excluded(headers: &HeaderMap) -> bool {
    let media_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let family = format!("{}/*", media_type.split('/').next().unwrap_or(""));
    EXCLUDED_CONTENT_TYPES.iter().any(|t| *t == media_type || *t == family)
}

/// `MutableHeaders.add_vary_header(name)`: appended to whatever `Vary` already says.
fn add_vary_header(headers: &mut HeaderMap, name: &str) {
    let existing: Vec<String> =
        headers.get_all(header::VARY).iter().filter_map(|v| v.to_str().ok()).map(str::to_string).collect();
    let vary = if existing.is_empty() { name.to_string() } else { format!("{}, {name}", existing.join(", ")) };
    if let Ok(value) = HeaderValue::from_str(&vary) {
        headers.insert(header::VARY, value);
    }
}

fn add_vary(headers: &mut HeaderMap) {
    add_vary_header(headers, "Accept-Encoding");
}

/// Starlette's CORS middleware leaves requests without `Origin` untouched and adds
/// `Vary: Origin` exactly when it echoes an origin. tower-http's layer is configured without
/// its own `Vary` list and sends `Access-Control-Allow-Credentials` on every response; this
/// adds Starlette's `Vary` and drops the CORS headers of requests that are not cross-origin.
/// An origin that is not listed gets `Vary: Origin` too (the answer depends on it, as with
/// Starlette, which echoed every origin while CORS_ORIGINS was empty) but no credentials header
/// (security test 2026-11-17, M5). Goes between the CORS and GZip layers.
pub async fn vary_origin(req: Request, next: Next) -> Response {
    let cross_origin = req.headers().contains_key(header::ORIGIN);
    let mut response = next.run(req).await;
    if !cross_origin {
        response.headers_mut().remove(header::ACCESS_CONTROL_ALLOW_CREDENTIALS);
        return response;
    }
    if !response.headers().contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN) {
        response.headers_mut().remove(header::ACCESS_CONTROL_ALLOW_CREDENTIALS);
    }
    add_vary_header(response.headers_mut(), "Origin");
    response
}

fn compress_all(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::with_capacity(bytes.len() / 3), Compression::new(LEVEL));
    // writing to a Vec cannot fail
    let _ = encoder.write_all(bytes);
    encoder.finish().unwrap_or_default()
}

pub async fn compress(req: Request, next: Next) -> Response {
    let accepts_gzip =
        req.headers().get(header::ACCEPT_ENCODING).and_then(|v| v.to_str().ok()).is_some_and(|v| v.contains("gzip"));
    let response = next.run(req).await;
    apply(response, accepts_gzip).await
}

pub async fn apply(response: Response, gzip: bool) -> Response {
    let (mut parts, body) = response.into_parts();
    if parts.headers.contains_key(header::CONTENT_ENCODING) || parts.status == StatusCode::PARTIAL_CONTENT || is_excluded(&parts.headers) {
        return Response::from_parts(parts, body);
    }
    // A body of unknown size with a Content-Length is a file sent in chunks: Starlette's
    // FileResponse sends it in one message below 64 KiB and streams it from there
    let declared: Option<u64> =
        parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
    let complete = parts.extensions.get::<Streamed>().is_none()
        && (body.size_hint().exact().is_some() || declared.is_some_and(|n| n < FILE_CHUNK_SIZE));
    if complete {
        let bytes = match axum::body::to_bytes(body, usize::MAX).await {
            Ok(bytes) => bytes,
            Err(_) => return Response::from_parts(parts, Body::empty()),
        };
        if bytes.len() < MINIMUM_SIZE {
            return Response::from_parts(parts, Body::from(bytes));
        }
        add_vary(&mut parts.headers);
        if !gzip {
            return Response::from_parts(parts, Body::from(bytes));
        }
        let compressed = if bytes.len() >= THREAD_MINIMUM_SIZE {
            let input = bytes.clone();
            tokio::task::spawn_blocking(move || compress_all(&input)).await.unwrap_or_else(|_| compress_all(&bytes))
        } else {
            compress_all(&bytes)
        };
        parts.headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        parts.headers.insert(header::CONTENT_LENGTH, HeaderValue::from(compressed.len()));
        return Response::from_parts(parts, Body::from(compressed));
    }
    add_vary(&mut parts.headers);
    if !gzip {
        return Response::from_parts(parts, body);
    }
    parts.headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    parts.headers.remove(header::CONTENT_LENGTH);
    let encoder = Some(GzEncoder::new(Vec::new(), Compression::new(LEVEL)));
    Response::from_parts(parts, Body::new(GzipBody { inner: body, encoder }))
}

/// A streamed body compressed on the fly: every chunk is sync-flushed, as Starlette does,
/// so the browser gets data as soon as the handler produces it.
struct GzipBody {
    inner: Body,
    encoder: Option<GzEncoder<Vec<u8>>>,
}

impl HttpBody for GzipBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        loop {
            if self.encoder.is_none() {
                return Poll::Ready(None);
            }
            match Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e))),
                Poll::Ready(Some(Ok(frame))) => {
                    let Ok(data) = frame.into_data() else { continue };
                    let encoder = self.encoder.as_mut().expect("checked above");
                    let _ = encoder.write_all(&data);
                    let _ = encoder.flush();
                    let out = std::mem::take(encoder.get_mut());
                    return Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::from(out)))));
                }
                Poll::Ready(None) => {
                    let tail = self.encoder.take().expect("checked above").finish().unwrap_or_default();
                    return Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::from(tail)))));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::io::Read;

    fn response(body: Body, content_type: &str) -> Response {
        Response::builder().header(header::CONTENT_TYPE, content_type).body(body).unwrap()
    }

    fn gunzip(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        GzDecoder::new(bytes).read_to_end(&mut out).unwrap();
        out
    }

    #[tokio::test]
    async fn small_bodies_are_left_alone() {
        let res = apply(response(Body::from("x".repeat(999)), "application/json"), true).await;
        assert!(res.headers().get(header::VARY).is_none());
        assert!(res.headers().get(header::CONTENT_ENCODING).is_none());
    }

    #[tokio::test]
    async fn large_bodies_get_vary_and_gzip_only_when_accepted() {
        let text = "omnia ".repeat(400);
        let plain = apply(response(Body::from(text.clone()), "application/json"), false).await;
        assert_eq!(plain.headers()[header::VARY], "Accept-Encoding");
        assert!(plain.headers().get(header::CONTENT_ENCODING).is_none());

        let res = apply(response(Body::from(text.clone()), "text/html; charset=utf-8"), true).await;
        assert_eq!(res.headers()[header::CONTENT_ENCODING], "gzip");
        let length: usize = res.headers()[header::CONTENT_LENGTH].to_str().unwrap().parse().unwrap();
        let body = axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap();
        assert_eq!(body.len(), length);
        assert_eq!(gunzip(&body), text.as_bytes());
    }

    #[tokio::test]
    async fn excluded_types_and_partial_responses_pass_through() {
        let big = "x".repeat(5000);
        for content_type in ["image/png", "audio/mpeg", "application/zip", "text/event-stream; charset=utf-8"] {
            let res = apply(response(Body::from(big.clone()), content_type), true).await;
            assert!(res.headers().get(header::VARY).is_none(), "{content_type}");
        }
        let mut partial = response(Body::from(big.clone()), "text/html");
        *partial.status_mut() = StatusCode::PARTIAL_CONTENT;
        assert!(apply(partial, true).await.headers().get(header::CONTENT_ENCODING).is_none());
    }

    #[tokio::test]
    async fn small_files_sent_as_streams_are_complete_bodies() {
        let stream = futures_stream(b"a,b\r\n".to_vec());
        let mut res = response(stream, "text/csv; charset=utf-8");
        res.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from(5));
        let res = apply(res, true).await;
        assert_eq!(res.headers()[header::CONTENT_LENGTH], "5");
        assert!(res.headers().get(header::VARY).is_none());
    }

    fn futures_stream(bytes: Vec<u8>) -> Body {
        let reader = std::io::Cursor::new(bytes);
        Body::from_stream(tokio_util::io::ReaderStream::new(reader))
    }

    #[tokio::test]
    async fn streamed_bodies_are_compressed_chunk_by_chunk() {
        let mut res = response(Body::from("abc".repeat(30000)), "text/css; charset=utf-8");
        res.extensions_mut().insert(Streamed);
        res.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from(90000));
        res.headers_mut().insert(header::VARY, HeaderValue::from_static("Origin"));
        let res = apply(res, true).await;
        assert!(res.headers().get(header::CONTENT_LENGTH).is_none());
        assert_eq!(res.headers()[header::VARY], "Origin, Accept-Encoding");
        let body = axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap();
        assert_eq!(gunzip(&body), "abc".repeat(30000).as_bytes());
    }
}
