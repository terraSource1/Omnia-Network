// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19g: a rules release imported by hand, for a server without internet. The Admin uploads
//! `omnia-rules-<YYYY.MM>.tar` (built by the release tool) holding exactly the signed bundle
//! `omnia-rules-<v>.bundle` and its `.sig`. It passes the same checks as a downloaded one, in this
//! order: bundle signature, format, never older than the installed bundle, test compile; then the
//! same switch into place (`install::check_compile_and_switch`). The uploaded tar and every file
//! taken out of it are deleted whatever the outcome.

use super::install::{self, Attempt};
use super::{format, BUNDLE_SIGNATURE_MAX_BYTES, RULES_DATA_DIR};
use crate::context::AppContext;
use crate::updates::manifest::{compare_versions, SIGNATURE_SUFFIX};
use crate::updates::UpdateError;
use crate::upload_stream::{self, StreamError};
use axum::body::Body;
use axum::http::HeaderMap;
use std::path::{Path, PathBuf};

/// The tar holds the bundle, its signature and USTAR headers: the bundle cap plus 1 MiB.
pub const MAX_UPLOAD_BYTES: u64 = format::MAX_BUNDLE_BYTES + (1 << 20);
const UPLOAD: &str = "upload.tar";
const BUNDLE_PREFIX: &str = "omnia-rules-";
const BUNDLE_SUFFIX: &str = ".bundle";

/// Why an import was refused: the fixed codes of the spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportError {
    /// `busy`, `bad_signature`, `disk_full`, `too_large`
    Update(UpdateError),
    /// Not newer than the installed bundle.
    NotNewer,
    /// Not a tar, missing or extra entries, a bad name, or a bundle that does not decode or compile.
    BadBundle,
    /// The upload broke off or was empty.
    Upload,
}

impl ImportError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Update(e) => e.code(),
            Self::NotNewer => "not_newer",
            Self::BadBundle => "bad_bundle",
            Self::Upload => "upload_failed",
        }
    }
}

impl From<StreamError> for ImportError {
    fn from(e: StreamError) -> Self {
        match e {
            StreamError::TooLarge => Self::Update(UpdateError::TooLarge),
            StreamError::Io => Self::Update(UpdateError::DiskFull),
            StreamError::Broken | StreamError::Empty => Self::Upload,
        }
    }
}

/// The rules version of a bundle file name (`omnia-rules-<v>.bundle`).
fn version_of_name(name: &str) -> Option<&str> {
    let version = name.strip_prefix(BUNDLE_PREFIX)?.strip_suffix(BUNDLE_SUFFIX)?;
    format::valid_version(version).then_some(version)
}

/// Uploads, checks and installs; returns the installed version. Only one rules install at a time.
pub async fn import_upload(ctx: &AppContext, headers: &HeaderMap, body: Body) -> Result<String, ImportError> {
    if upload_stream::declared_too_large(headers, MAX_UPLOAD_BYTES) {
        return Err(ImportError::Update(UpdateError::TooLarge));
    }
    let _running = install::begin().map_err(ImportError::Update)?;
    let root = ctx.settings.project_root.clone();
    let dir = root.join(RULES_DATA_DIR);
    tokio::fs::create_dir_all(&dir).await.map_err(|_| ImportError::Update(UpdateError::DiskFull))?;
    // the tar, then the bundle taken out of it
    if upload_stream::free_space(&dir).is_some_and(|free| free < 2 * MAX_UPLOAD_BYTES) {
        return Err(ImportError::Update(UpdateError::DiskFull));
    }
    let upload = dir.join(UPLOAD);
    let result = match upload_stream::body_to_file(body, &upload, MAX_UPLOAD_BYTES).await {
        Ok(_) => install_tar(ctx, &root, &upload).await,
        Err(e) => Err(e.into()),
    };
    let _ = tokio::fs::remove_file(&upload).await;
    result
}

/// The bundle (as `incoming.bundle`) and its signature, taken out of the tar.
struct Unpacked {
    version: String,
    signature: String,
}

/// Exactly `omnia-rules-<v>.bundle` and `omnia-rules-<v>.bundle.sig`, nothing else.
fn unpack_tar(tar_path: &Path, incoming: &Path) -> Result<Unpacked, ImportError> {
    let mut file = std::fs::File::open(tar_path).map_err(|_| ImportError::BadBundle)?;
    let len = file.metadata().map_err(|_| ImportError::BadBundle)?.len();
    let entries = super::tar::entries(&mut file, len, 2).map_err(|_| ImportError::BadBundle)?;
    let bundle = entries.iter().find(|e| version_of_name(&e.name).is_some()).ok_or(ImportError::BadBundle)?;
    let version = version_of_name(&bundle.name).unwrap_or_default().to_string();
    let sig_name = format!("{}{SIGNATURE_SUFFIX}", bundle.name);
    let sig = entries.iter().find(|e| e.name == sig_name).ok_or(ImportError::BadBundle)?;
    if entries.len() != 2 || bundle.size == 0 || bundle.size > format::MAX_BUNDLE_BYTES || sig.size > BUNDLE_SIGNATURE_MAX_BYTES as u64 {
        return Err(ImportError::BadBundle);
    }
    let mut signature = Vec::new();
    super::tar::copy_entry(&mut file, sig, &mut signature).map_err(|_| ImportError::BadBundle)?;
    let signature = String::from_utf8(signature).map_err(|_| ImportError::Update(UpdateError::BadSignature))?;
    let mut out = std::fs::File::create(incoming).map_err(|_| ImportError::Update(UpdateError::DiskFull))?;
    super::tar::copy_entry(&mut file, bundle, &mut out).map_err(|_| ImportError::BadBundle)?;
    Ok(Unpacked { version, signature })
}

async fn install_tar(ctx: &AppContext, root: &Path, tar_path: &Path) -> Result<String, ImportError> {
    let incoming: PathBuf = root.join(RULES_DATA_DIR).join(install::INCOMING);
    let unpacked = tokio::task::spawn_blocking({
        let (tar_path, incoming) = (tar_path.to_path_buf(), incoming.clone());
        move || unpack_tar(&tar_path, &incoming)
    })
    .await
    .unwrap_or(Err(ImportError::BadBundle));
    let result = match unpacked {
        Ok(unpacked) => verify_and_install(ctx, root, &incoming, unpacked).await,
        Err(e) => Err(e),
    };
    if result.is_err() {
        let _ = tokio::fs::remove_file(&incoming).await;
    }
    result
}

async fn verify_and_install(ctx: &AppContext, root: &Path, incoming: &Path, unpacked: Unpacked) -> Result<String, ImportError> {
    let Unpacked { version, signature } = unpacked;
    let from = install::installed_version_of(root).await;
    let started_at = install::now();
    let attempt = Attempt { from: &from, version: &version, started_at: &started_at, source: "import" };
    // 1. the signature of the whole bundle, before anything in it is read
    let bytes = tokio::fs::read(incoming).await.map_err(|_| ImportError::BadBundle)?;
    if !super::verify_release_signature(&bytes, &signature) {
        let _ = install::finish(ctx, attempt, Err(UpdateError::BadSignature)).await;
        return Err(ImportError::Update(UpdateError::BadSignature));
    }
    // 2. the header says the version of the file name
    if format::read_header(&bytes).map(|(h, _)| h.version).ok().as_deref() != Some(version.as_str()) {
        return Err(ImportError::BadBundle);
    }
    // 3. never older than (nor the same as) the installed bundle
    if !from.is_empty() && compare_versions(&version, &from).is_le() {
        return Err(ImportError::NotNewer);
    }
    // 4. decoded, compiled and switched as a downloaded bundle
    let result = install::check_compile_and_switch(ctx, root, bytes, signature, version.clone(), None).await;
    install::finish(ctx, attempt, result).await.map_err(|e| if e == UpdateError::BadAnswer { ImportError::BadBundle } else { ImportError::Update(e) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_names_carry_a_rules_version() {
        assert_eq!(version_of_name("omnia-rules-2026.12.bundle"), Some("2026.12"));
        assert_eq!(version_of_name("omnia-rules-2026.12.1.bundle"), Some("2026.12.1"));
        for bad in ["omnia-rules-2026.12.bundle.sig", "omnia-rules-26.12.bundle", "rules-2026.12.bundle", "omnia-rules-.bundle"] {
            assert_eq!(version_of_name(bad), None, "{bad}");
        }
    }
}
