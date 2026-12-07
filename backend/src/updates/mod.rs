// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Secure updates (session 19): Omnia checks GitHub Releases for new versions, verifies the Ed25519
//! signature of the release manifest, asks the Admin, backs up, installs and rolls back by itself
//! when the new version does not come up healthy. Monthly YARA rules arrive as one signed bundle.
//!
//! Contract: `omnia-agent-notes/session19-spec.md`. Parts:
//! - A: the check job, download and verification, install, health mark, rollback guard, routes
//!   (`check`, `apply`, `routes`, `backend/deploy/omnia-update-guard.sh`)
//! - B: the release tool (`backend/tools/release/`, docs/RELEASING.md)
//! - C: the signed rules bundle (`rules_bundle`) and weekly housekeeping (`crate::housekeeping`)
//! - D: the "Aggiornamenti" page, texts in 5 languages, docs
//!
//! Shared (skeleton, owned by the integrator): `signing`, `manifest`, `http`, `releases`, `db`.
//! Privacy: only downloads from GitHub; nothing about the installation is ever sent. Every route
//! lives under `/api/updates/` and is Admin only (`access_control`).

pub mod apply;
pub mod check;
pub mod db;
pub mod http;
pub mod import;
pub mod manifest;
pub mod releases;
pub mod routes;
pub mod rules_bundle;
pub mod signing;

/// Fixed error codes (`server_msg.updates.error.<code>`); provider answers are never echoed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateError {
    Network,
    NotAllowedHost,
    NotFound,
    RateLimited,
    BadAnswer,
    TooLarge,
    BadSignature,
    BadChecksum,
    BadManifest,
    NoUpdate,
    NotReady,
    Busy,
    DiskFull,
    ManualUpdateNeeded,
}

impl UpdateError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::NotAllowedHost => "not_allowed_host",
            Self::NotFound => "not_found",
            Self::RateLimited => "rate_limited",
            Self::BadAnswer => "bad_answer",
            Self::TooLarge => "too_large",
            Self::BadSignature => "bad_signature",
            Self::BadChecksum => "bad_checksum",
            Self::BadManifest => "bad_manifest",
            Self::NoUpdate => "no_update",
            Self::NotReady => "not_ready",
            Self::Busy => "busy",
            Self::DiskFull => "disk_full",
            Self::ManualUpdateNeeded => "manual_update_needed",
        }
    }
}

/// Folder of the update channel under the project root (`data/updates/`): downloads, the install
/// state file `state`, and the previous version kept for rollback.
pub const UPDATES_DIR: &str = "data/updates";

/// Every update route: A's (`routes::routes`, `import::routes`) and C's housekeeping ones.
pub fn routes() -> axum::Router<crate::context::AppContext> {
    routes::routes().merge(import::routes()).merge(crate::housekeeping::routes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(UpdateError::BadSignature.code(), "bad_signature");
        assert_eq!(UpdateError::ManualUpdateNeeded.code(), "manual_update_needed");
    }
}
