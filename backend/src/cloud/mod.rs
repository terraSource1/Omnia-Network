// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Cloud (session 16b): read-only check of the company's AWS, Azure, Google Cloud and Hetzner
//! accounts — inventory, dangerous settings, links to the devices Omnia already knows.
//!
//! Contract: `omnia-agent-notes/session16b-spec.md`. Parts:
//! - A: AWS (`aws`): Signature V4, EC2, S3, IAM, RDS, CloudTrail
//! - B: Azure and Google Cloud (`azure`, `gcp`)
//! - C: Hetzner, the rules, the sync job and store, links, routes (`hetzner`, `rules`, `sync`, `link`, `routes`)
//! - D: the "Cloud" view, texts in 5 languages, docs
//!
//! Shared by everyone (skeleton, owned by the integrator): `db` (schema), `model` (the normalised
//! resources, rule ids, caps, error codes, text cleaning), `http` (the only HTTP client: official API
//! hosts only, HTTPS, no redirects, capped answers) and the dispatch below.
//!
//! Omnia never changes anything in the cloud: only read calls exist. Credentials are sealed with
//! `secret_box`, never returned, logged or audited. Every route lives under `/api/cloud/` and is Admin
//! only, reads included (`access_control`).

pub mod aws;
pub mod azure;
pub mod db;
pub mod gcp;
pub mod hetzner;
pub mod http;
pub mod link;
pub mod model;
pub mod routes;
pub mod rules;
pub mod sync;

use model::{Caps, Collection, CollectError, Credentials};
use serde_json::Value;

/// The providers an account can have (`cloud_accounts.provider`).
pub const PROVIDERS: [&str; 4] = ["aws", "azure", "gcp", "hetzner"];

/// One cheap identity call with these credentials (used before saving an account and by "test").
pub async fn provider_test(provider: &str, client: &http::Client, creds: &Credentials, config: &Value) -> Result<(), CollectError> {
    match provider {
        "aws" => aws::test(client, creds, config).await,
        "azure" => azure::test(client, creds, config).await,
        "gcp" => gcp::test(client, creds, config).await,
        "hetzner" => hetzner::test(client, creds, config).await,
        _ => Err(CollectError::InvalidInput),
    }
}

/// Reads everything the provider exposes with these credentials, normalised (`model`).
pub async fn provider_collect(provider: &str, client: &http::Client, creds: &Credentials, config: &Value, caps: &Caps) -> Collection {
    match provider {
        "aws" => aws::collect(client, creds, config, caps).await,
        "azure" => azure::collect(client, creds, config, caps).await,
        "gcp" => gcp::collect(client, creds, config, caps).await,
        "hetzner" => hetzner::collect(client, creds, config, caps).await,
        _ => Collection::default(),
    }
}
