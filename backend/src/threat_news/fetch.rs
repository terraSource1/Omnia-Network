// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The real downloader: the source's fixed HTTPS URL, GET only, no redirects, no cookies, time
//! and size capped while the answer arrives. Nothing about the company is sent (no query built
//! from local data, a fixed User-Agent).

use super::sources::{Format, Source};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const USER_AGENT: &str = "Omnia-Network threat news updater";

/// Downloads `url`, which must be the source's fixed URL or lie under it (CSAF files).
pub async fn fetch_https(source: &'static Source, url: String) -> Result<Vec<u8>, String> {
    // the KEV catalogue comes with the vulnerability lists, everything else with the news
    let group = if source.format == Format::Kev { crate::egress::Group::VulnLists } else { crate::egress::Group::ThreatNews };
    if !crate::egress::allowed(group) {
        return Err("outbound traffic for this group is not allowed".into());
    }
    if !url.starts_with(source.url) || !url.starts_with("https://") {
        return Err("URL outside the source".into());
    }
    let client = crate::http_client::internet()
        .timeout(TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .user_agent(USER_AGENT)
        .build()
        .map_err(|e| e.to_string())?;
    let accept = match source.format {
        Format::GithubJson => "application/vnd.github+json",
        Format::EuvdJson | Format::Kev | Format::Csaf => "application/json, text/csv;q=0.9",
        Format::Rss | Format::Atom => "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8",
    };
    let mut response = client.get(&url).header(reqwest::header::ACCEPT, accept).send().await.map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        if body.len() + chunk.len() > source.max_bytes {
            return Err(format!("answer larger than {} bytes", source.max_bytes));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
