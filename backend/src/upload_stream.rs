// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! A raw request body (`application/octet-stream`) written to a file as it arrives, with a size
//! cap (offline imports, session 19g): never collected in memory, and the file is removed when the
//! body is refused or broken. The caller removes it after use.

use axum::body::Body;
use http_body::Body as _;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::pin::Pin;
use tokio::io::AsyncWriteExt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    /// More bytes than the cap (declared or sent).
    TooLarge,
    /// The file could not be written.
    Io,
    /// The client went away or the body broke off (time limit included).
    Broken,
    /// No byte at all.
    Empty,
}

/// What was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    pub size: u64,
    /// SHA-256 of the bytes, lowercase hex.
    pub sha256: String,
}

/// Size the client declared (`Content-Length`) when it is over `cap`: refuse before reading.
pub fn declared_too_large(headers: &axum::http::HeaderMap, cap: u64) -> bool {
    headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .is_some_and(|n| n > cap)
}

/// Writes `body` to `dest` (created or truncated), at most `cap` bytes; on any error `dest` is gone.
pub async fn body_to_file(body: Body, dest: &Path, cap: u64) -> Result<Written, StreamError> {
    let result = write(body, dest, cap).await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(dest).await;
    }
    result
}

async fn write(mut body: Body, dest: &Path, cap: u64) -> Result<Written, StreamError> {
    let mut file = tokio::fs::File::create(dest).await.map_err(|_| StreamError::Io)?;
    let mut hash = Sha256::new();
    let mut size: u64 = 0;
    while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let Ok(data) = frame.map_err(|_| StreamError::Broken)?.into_data() else { continue };
        size += data.len() as u64;
        if size > cap {
            return Err(StreamError::TooLarge);
        }
        hash.update(&data);
        file.write_all(&data).await.map_err(|_| StreamError::Io)?;
    }
    file.flush().await.map_err(|_| StreamError::Io)?;
    if size == 0 {
        return Err(StreamError::Empty);
    }
    Ok(Written { size, sha256: hex::encode(hash.finalize()) })
}

/// Free bytes on the disk of `dir` (None when unknown).
pub fn free_space(dir: &Path) -> Option<u64> {
    crate::sysmetrics::disk_usage(dir.to_str()?).map(|d| d.free as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("omnia_upload_stream_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn writes_within_the_cap_and_removes_the_file_over_it() {
        let dir = temp("cap");
        let dest = dir.join("up.bin");
        let written = body_to_file(Body::from(vec![7u8; 1000]), &dest, 1000).await.unwrap();
        assert_eq!(written.size, 1000);
        assert_eq!(written.sha256, hex::encode(Sha256::digest(vec![7u8; 1000])));
        assert_eq!(std::fs::read(&dest).unwrap().len(), 1000);
        assert_eq!(body_to_file(Body::from(vec![7u8; 1001]), &dest, 1000).await.unwrap_err(), StreamError::TooLarge);
        assert!(!dest.exists());
        assert_eq!(body_to_file(Body::empty(), &dest, 1000).await.unwrap_err(), StreamError::Empty);
        assert!(!dest.exists());
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(axum::http::header::CONTENT_LENGTH, "1001".parse().unwrap());
        assert!(declared_too_large(&headers, 1000) && !declared_too_large(&headers, 1001));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
