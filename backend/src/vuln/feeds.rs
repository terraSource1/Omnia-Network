// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The official lists Omnia downloads (fixed HTTPS URLs, never one from user input), when each is
//! due, and their import. A download goes to a file under `data/vuln/` (size capped while it
//! arrives), is read from there as a stream (one record in memory at a time, decompressed size
//! capped) into SQLite in batches, and the file is deleted. Nothing about the company's software
//! or devices is ever sent: only these fixed files are fetched.
//!
//! Licences (also in backend/deploy/THIRD_PARTY_FEEDS.md):
//! - CISA Known Exploited Vulnerabilities catalogue: CC0 1.0.
//! - NVD CVE JSON 2.0 feeds: US government public data; NVD asks for the notice
//!   "This product uses data from the NVD API but is not endorsed or certified by the NVD."
//! - OSV exports, per source: AlmaLinux (MIT), Rocky Linux (BSD), Alpine SecDB (CC-BY-SA 4.0,
//!   attribution). Debian is left out (no licence stated for the converted data) and Ubuntu too
//!   (its export is about 800 MB).
//! - CISA ICS and ICS medical advisories (CSAF 2.0, TLP:CLEAR, session 19e): off unless an Admin
//!   switches them on; they name the advisory of a finding, they never create one (`cisa`).
//!
//! Only the hosts of `ALLOWED_HOSTS` are ever contacted, over HTTPS, without redirects. The same
//! files can be imported by hand (session 19g, `IMPORT_FEEDS`, `super::import_routes`): read by the
//! same importers with the same caps.

use super::{cisa, nvd, osv, store, Caps, CveRecord};
use sqlx::SqlitePool;
use std::future::Future;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

pub const KEV_ID: &str = "kev";
pub const KEV_URL: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub const KEV_LICENCE: &str = "CC0 1.0 (CISA)";
pub const NVD_LICENCE: &str = "Public data of the US NVD. This product uses data from the NVD API but is not endorsed or certified by the NVD.";
pub const NVD_MODIFIED_ID: &str = "nvd_modified";
const NVD_BASE: &str = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-";
/// CISA ICS / ICSMA advisories: the archive of CISA's public CSAF repository (one fixed URL; the
/// GitHub archive link answers with a redirect to this host, which the downloader never follows).
pub const CISA_ICS_ID: &str = "cisa_ics";
pub const CISA_ICS_URL: &str = "https://codeload.github.com/cisagov/CSAF/zip/refs/heads/develop";
pub const CISA_ICS_LICENCE: &str = "Public data of the US CISA (ICS advisories, CSAF 2.0, TLP:CLEAR)";
/// The only hosts the downloader contacts.
pub const ALLOWED_HOSTS: [&str; 4] = ["www.cisa.gov", "nvd.nist.gov", "storage.googleapis.com", "codeload.github.com"];
/// The first year downloaded (full profile); Lite keeps the last `LITE_YEARS`.
pub const FIRST_YEAR: i32 = 2010;
pub const LITE_YEARS: i32 = 5;

const DAY: f64 = 86_400.0;
const KEV_REFRESH: f64 = DAY;
const MODIFIED_REFRESH: f64 = DAY;
/// A year feed is downloaded again after this long, or sooner when the daily "modified" feed
/// (which covers about 8 days) has not been imported for a week.
const YEAR_REFRESH: f64 = 30.0 * DAY;
const MODIFIED_GAP: f64 = 7.0 * DAY;
const OSV_REFRESH: f64 = 7.0 * DAY;
/// CISA publishes ICS advisories several times a week; the archive is large, so every 3 days.
const CISA_ICS_REFRESH: f64 = 3.0 * DAY;
/// The least time between two attempts on one source after a failure.
pub const RETRY_AFTER: f64 = 3600.0;

const KEV_MAX_BYTES: u64 = 8 << 20;
const NVD_MAX_BYTES: u64 = 64 << 20;
/// Unpacked size of one NVD feed (2024 is about 300 MB).
const NVD_MAX_UNPACKED: u64 = 1 << 30;
/// The CSAF repository archive (every CISA advisory with signatures and hashes; not measured
/// against the real file, see the session 19e report).
const CISA_ICS_MAX_BYTES: u64 = 512 << 20;
const KEV_MAX_ENTRIES: usize = 20_000;
const BATCH: usize = 250;

pub struct OsvEcosystem {
    pub id: &'static str,
    pub ecosystem: &'static str,
    pub url: &'static str,
    pub licence: &'static str,
    pub max_bytes: u64,
}

pub const OSV_ECOSYSTEMS: &[OsvEcosystem] = &[
    OsvEcosystem { id: "osv_almalinux", ecosystem: "AlmaLinux", url: "https://storage.googleapis.com/osv-vulnerabilities/AlmaLinux/all.zip", licence: "MIT (AlmaLinux, via OSV.dev)", max_bytes: 64 << 20 },
    OsvEcosystem { id: "osv_rocky", ecosystem: "Rocky Linux", url: "https://storage.googleapis.com/osv-vulnerabilities/Rocky%20Linux/all.zip", licence: "BSD (Rocky Linux, via OSV.dev)", max_bytes: 64 << 20 },
    OsvEcosystem { id: "osv_alpine", ecosystem: "Alpine", url: "https://storage.googleapis.com/osv-vulnerabilities/Alpine/all.zip", licence: "CC-BY-SA 4.0 (Alpine SecDB, via OSV.dev)", max_bytes: 64 << 20 },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Kev,
    NvdYear(i32),
    NvdModified,
    Osv(usize),
    /// CISA ICS / ICSMA advisories from this year on.
    CisaIcs(i32),
}

/// One source to fetch: its id in `vuln_sources`, URL and how often it is due.
#[derive(Debug, Clone, PartialEq)]
pub struct Source {
    pub id: String,
    pub url: String,
    pub kind: Kind,
    pub max_bytes: u64,
}

/// Every source for the profile, in download order: KEV, the modified feed, then the years
/// newest first, so that at the row cap the oldest years are the ones left out; the OSV lists and
/// the CISA ICS advisories when switched on.
pub fn sources(caps: &Caps, current_year: i32, osv_enabled: bool, cisa_ics_enabled: bool) -> Vec<Source> {
    let mut out = vec![
        Source { id: KEV_ID.into(), url: KEV_URL.into(), kind: Kind::Kev, max_bytes: KEV_MAX_BYTES },
        Source { id: NVD_MODIFIED_ID.into(), url: format!("{NVD_BASE}modified.json.gz"), kind: Kind::NvdModified, max_bytes: NVD_MAX_BYTES },
    ];
    let first = if caps.lite { current_year - LITE_YEARS + 1 } else { FIRST_YEAR };
    for year in (first..=current_year).rev() {
        out.push(Source { id: format!("nvd_{year}"), url: format!("{NVD_BASE}{year}.json.gz"), kind: Kind::NvdYear(year), max_bytes: NVD_MAX_BYTES });
    }
    if osv_enabled {
        for (i, e) in OSV_ECOSYSTEMS.iter().enumerate() {
            out.push(Source { id: e.id.into(), url: e.url.into(), kind: Kind::Osv(i), max_bytes: e.max_bytes });
        }
    }
    if cisa_ics_enabled {
        out.push(Source { id: CISA_ICS_ID.into(), url: CISA_ICS_URL.into(), kind: Kind::CisaIcs(first), max_bytes: CISA_ICS_MAX_BYTES });
    }
    out
}

/// Whether `source` is due at `now`, from the stored attempts.
pub fn is_due(source: &Source, rows: &[store::SourceRow], now: f64) -> bool {
    let row = rows.iter().find(|r| r.id == source.id);
    if let Some(r) = row {
        if r.last_error.is_some() && r.last_attempt.is_some_and(|at| now - at < RETRY_AFTER) {
            return false;
        }
    }
    let age = row.and_then(|r| r.updated_at).map(|at| now - at);
    match source.kind {
        Kind::Kev => age.map_or(true, |a| a >= KEV_REFRESH),
        Kind::NvdModified => age.map_or(true, |a| a >= MODIFIED_REFRESH),
        Kind::Osv(_) => age.map_or(true, |a| a >= OSV_REFRESH),
        Kind::CisaIcs(_) => age.map_or(true, |a| a >= CISA_ICS_REFRESH),
        Kind::NvdYear(_) => {
            let modified_age = rows.iter().find(|r| r.id == NVD_MODIFIED_ID).and_then(|r| r.updated_at).map(|at| now - at);
            age.map_or(true, |a| a >= YEAR_REFRESH || (a >= MODIFIED_GAP && modified_age.map_or(true, |m| m >= MODIFIED_GAP)))
        }
    }
}

/// Feeds records from a blocking reader to the async importer through a small bounded channel,
/// so at most two batches wait in memory.
async fn run_import<P>(pool: &SqlitePool, caps: &Caps, produce: P) -> Result<(usize, bool), String>
where
    P: FnOnce(&mut dyn FnMut(CveRecord) -> Result<(), String>) -> Result<usize, String> + Send + 'static,
{
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<CveRecord>>(2);
    let reader = tokio::task::spawn_blocking(move || {
        let mut batch = Vec::with_capacity(BATCH);
        let mut push = |record: CveRecord| -> Result<(), String> {
            batch.push(record);
            if batch.len() >= BATCH {
                tx.blocking_send(std::mem::replace(&mut batch, Vec::with_capacity(BATCH))).map_err(|_| "import stopped".to_string())?;
            }
            Ok(())
        };
        let read = produce(&mut push)?;
        if !batch.is_empty() {
            tx.blocking_send(batch).map_err(|_| "import stopped".to_string())?;
        }
        Ok::<usize, String>(read)
    });
    let mut rows = store::affected_rows(pool).await;
    let mut truncated = false;
    let mut failed = None;
    while let Some(batch) = rx.recv().await {
        match store::import_batch(pool, &batch, caps, &mut rows).await {
            Ok(t) => truncated |= t,
            Err(e) => {
                failed = Some(format!("storage error: {e}"));
                break;
            }
        }
    }
    drop(rx);
    let read = reader.await.map_err(|e| e.to_string())?;
    if let Some(e) = failed {
        return Err(e);
    }
    read.map(|n| (n, truncated))
}

/// Imports an NVD feed file (`.json.gz`).
pub async fn import_nvd(pool: &SqlitePool, caps: &Caps, path: PathBuf) -> Result<(usize, bool), String> {
    let summary = caps.summary_chars;
    run_import(pool, caps, move |push| {
        let file = std::fs::File::open(&path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        let unpacked = flate2::read::GzDecoder::new(BufReader::new(file)).take(NVD_MAX_UNPACKED);
        super::stream::for_each_item(BufReader::with_capacity(64 << 10, unpacked), "vulnerabilities", |item: nvd::Item| push(nvd::record(item, summary)))
    })
    .await
}

/// Imports an OSV export zip of one ecosystem.
pub async fn import_osv(pool: &SqlitePool, caps: &Caps, path: PathBuf, ecosystem: &'static str) -> Result<(usize, bool), String> {
    let summary = caps.summary_chars;
    run_import(pool, caps, move |push| osv::for_each_in_zip(&path, ecosystem, summary, push)).await
}

/// Imports the KEV catalogue (JSON); every entry must name a CVE.
pub async fn import_kev(pool: &SqlitePool, path: PathBuf) -> Result<(usize, bool), String> {
    let entries = tokio::task::spawn_blocking(move || {
        let file = std::fs::File::open(&path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        let mut entries = Vec::new();
        super::stream::for_each_item(BufReader::new(file).take(KEV_MAX_BYTES), "vulnerabilities", |e: store::KevEntry| {
            if !e.cve_id.starts_with("CVE-") || e.cve_id.len() > 32 {
                return Err("an entry without a CVE id".into());
            }
            if entries.len() >= KEV_MAX_ENTRIES {
                return Err("more entries than expected".into());
            }
            entries.push(e);
            Ok(())
        })?;
        if entries.is_empty() {
            return Err("empty catalogue".to_string());
        }
        Ok::<_, String>(entries)
    })
    .await
    .map_err(|e| e.to_string())??;
    store::replace_kev(pool, &entries).await.map_err(|e| format!("storage error: {e}"))?;
    Ok((entries.len(), false))
}

/// `data/vuln/` under the project root (temporary downloads only).
pub fn download_dir(project_root: &Path) -> PathBuf {
    project_root.join("data").join("vuln")
}

/// Whether `url` is HTTPS to one of `ALLOWED_HOSTS` (default port, no user name or password).
pub fn allowed_url(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url) else { return false };
    parsed.scheme() == "https"
        && parsed.port().is_none()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.host_str().is_some_and(|h| ALLOWED_HOSTS.contains(&h))
}

/// Test runs never download: while `OMNIA_TESTING=1` (and in unit tests) `fetch_https` serves the
/// files a test installed here, by URL, and fails for any other URL. Production never installs any.
static TEST_FILES: std::sync::RwLock<Option<std::collections::HashMap<String, Vec<u8>>>> = std::sync::RwLock::new(None);

#[doc(hidden)]
pub fn set_test_files(files: Option<std::collections::HashMap<String, Vec<u8>>>) {
    *TEST_FILES.write().unwrap_or_else(|p| p.into_inner()) = files;
}

/// The answer of a test run to `url` (`None` outside test runs: the real download goes ahead).
fn test_download(url: &str, dest: &Path, max_bytes: u64) -> Option<Result<(), String>> {
    if !cfg!(test) && !crate::threats::is_test_env() {
        return None;
    }
    let files = TEST_FILES.read().unwrap_or_else(|p| p.into_inner());
    Some(match files.as_ref().and_then(|f| f.get(url)) {
        Some(bytes) if bytes.len() as u64 > max_bytes => Err(format!("answer larger than {max_bytes} bytes")),
        Some(bytes) => std::fs::write(dest, bytes).map_err(|e| format!("cannot write {}: {e}", dest.display())),
        None => Err("HTTP 404 (test run: nothing is downloaded)".into()),
    })
}

/// The real downloader: fixed HTTPS URL of an allowed host, no redirects, time and size capped,
/// written to `dest`.
pub async fn fetch_https(url: String, dest: PathBuf, max_bytes: u64) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    if !allowed_url(&url) {
        return Err("host not allowed".into());
    }
    if !crate::egress::allowed(crate::egress::Group::VulnLists) {
        return Err("outbound traffic for vulnerability lists is not allowed".into());
    }
    if let Some(answer) = test_download(&url, &dest, max_bytes) {
        return answer;
    }
    let client = crate::http_client::internet()
        .timeout(std::time::Duration::from_secs(15 * 60))
        .connect_timeout(std::time::Duration::from_secs(30))
        .user_agent("Omnia-Network vulnerability list updater")
        .build()
        .map_err(|e| e.to_string())?;
    let mut response = client.get(&url).send().await.map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status()));
    }
    let mut file = tokio::fs::File::create(&dest).await.map_err(|e| format!("cannot write {}: {e}", dest.display()))?;
    let mut written: u64 = 0;
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        written += chunk.len() as u64;
        if written > max_bytes {
            return Err(format!("answer larger than {max_bytes} bytes"));
        }
        file.write_all(&chunk).await.map_err(|e| e.to_string())?;
    }
    file.flush().await.map_err(|e| e.to_string())
}

/// Downloads and imports one source with the given downloader; the file is always deleted.
pub async fn refresh_one<F, Fut>(pool: &SqlitePool, caps: &Caps, dir: &Path, source: &Source, fetch: &F) -> Result<(usize, bool), String>
where
    F: Fn(String, PathBuf, u64) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let path = dir.join(format!("{}.download", source.id));
    let outcome = match fetch(source.url.clone(), path.clone(), source.max_bytes).await {
        Err(e) => Err(e),
        Ok(()) => import_file(pool, caps, source, path.clone()).await,
    };
    let _ = std::fs::remove_file(&path);
    outcome
}

/// Imports the file of `source` at `path` (downloaded, or uploaded by an Admin) with the importer
/// of its kind and that importer's caps. The caller deletes the file.
pub async fn import_file(pool: &SqlitePool, caps: &Caps, source: &Source, path: PathBuf) -> Result<(usize, bool), String> {
    match source.kind {
        Kind::Kev => import_kev(pool, path).await,
        Kind::NvdYear(_) | Kind::NvdModified => import_nvd(pool, caps, path).await,
        Kind::Osv(i) => import_osv(pool, caps, path, OSV_ECOSYSTEMS[i].ecosystem).await,
        Kind::CisaIcs(first_year) => cisa::import_zip(pool, path, first_year, caps.lite).await,
    }
}

// ---- imported by hand (session 19g) ------------------------------------------------------------

/// A list an Admin can import by hand: the official file to download on a connected computer and,
/// for NVD, its `.meta` file (size and SHA-256). `{year}` stands for the year of an NVD year feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportFeed {
    pub feed: &'static str,
    pub url: &'static str,
    pub meta_url: Option<&'static str>,
}

/// The feeds of `POST /api/vuln/import/:feed`, with their official download addresses (the same
/// fixed URLs the scheduled download uses; the frontend reads them from `GET /api/vuln/status`).
pub const IMPORT_FEEDS: [ImportFeed; 6] = [
    ImportFeed { feed: "kev", url: KEV_URL, meta_url: None },
    ImportFeed { feed: "nvd_year", url: "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz", meta_url: Some("https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.meta") },
    ImportFeed { feed: "nvd_modified", url: "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz", meta_url: Some("https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.meta") },
    ImportFeed { feed: "osv_almalinux", url: "https://storage.googleapis.com/osv-vulnerabilities/AlmaLinux/all.zip", meta_url: None },
    ImportFeed { feed: "osv_rocky", url: "https://storage.googleapis.com/osv-vulnerabilities/Rocky%20Linux/all.zip", meta_url: None },
    ImportFeed { feed: "osv_alpine", url: "https://storage.googleapis.com/osv-vulnerabilities/Alpine/all.zip", meta_url: None },
];

/// The source an imported file of `feed` fills (`year` only for `nvd_year`): one of the profile's
/// sources (Lite: the recent NVD years), the Linux lists whatever their switch says. `None` for an
/// unknown feed or a year outside the profile.
pub fn import_source(caps: &Caps, current_year: i32, feed: &str, year: Option<i32>) -> Option<Source> {
    let id = match (feed, year) {
        ("nvd_year", Some(year)) => format!("nvd_{year}"),
        ("nvd_year", None) | (_, Some(_)) => return None,
        (feed, None) => feed.to_string(),
    };
    if !IMPORT_FEEDS.iter().any(|f| f.feed == feed) {
        return None;
    }
    sources(caps, current_year, true, false).into_iter().find(|s| s.id == id)
}

/// The year of an NVD year feed, read from the file itself: the year in the id of its first CVE
/// (NVD groups the year feeds by the year of the CVE id). Reads only up to that first item.
/// Blocking; `None` when the file is not a gzip NVD feed.
pub fn nvd_feed_year(path: &Path) -> Option<i32> {
    #[derive(serde::Deserialize)]
    struct Cve {
        id: String,
    }
    #[derive(serde::Deserialize)]
    struct Item {
        cve: Cve,
    }
    let file = std::fs::File::open(path).ok()?;
    let unpacked = flate2::read::GzDecoder::new(BufReader::new(file)).take(NVD_MAX_UNPACKED);
    let mut year = None;
    let _ = super::stream::for_each_item(BufReader::with_capacity(64 << 10, unpacked), "vulnerabilities", |item: Item| {
        let mut parts = item.cve.id.split('-');
        if let (Some("CVE"), Some(y)) = (parts.next(), parts.next()) {
            year = (y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit())).then(|| y.parse().ok()).flatten();
        }
        Err("first item read".to_string())
    });
    year
}

/// The fields of an NVD `.meta` file that are checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvdMeta {
    /// SHA-256 of the unpacked JSON, lowercase hex.
    pub sha256: String,
    /// Size of the unpacked JSON.
    pub size: Option<u64>,
    /// Size of the `.json.gz` file.
    pub gz_size: Option<u64>,
}

/// Parses an NVD `.meta` file (`lastModifiedDate:...`, `size:N`, `zipSize:N`, `gzSize:N`,
/// `sha256:HEX`, one per line); `None` when it is not one.
pub fn parse_nvd_meta(text: &str) -> Option<NvdMeta> {
    let mut sha256 = None;
    let (mut size, mut gz_size) = (None, None);
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (key, value) = line.split_once(':')?;
        let number = || value.trim().parse::<u64>().ok();
        match key.trim() {
            "sha256" => {
                let hex = value.trim();
                if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                sha256 = Some(hex.to_ascii_lowercase());
            }
            "size" => size = Some(number()?),
            "gzSize" => gz_size = Some(number()?),
            "zipSize" => {
                number()?;
            }
            "lastModifiedDate" => {}
            _ => return None,
        }
    }
    Some(NvdMeta { sha256: sha256?, size, gz_size })
}

/// Whether the NVD file at `path` is the one `meta` describes: the SHA-256 and size of the
/// unpacked JSON (read as a stream, capped), or the SHA-256 of the `.json.gz` itself
/// (`gz_sha256`, computed while it was uploaded) with its size. Blocking.
pub fn nvd_file_matches(path: &Path, meta: &NvdMeta, gz_sha256: &str, gz_len: u64) -> bool {
    use sha2::{Digest, Sha256};
    if meta.gz_size.is_some_and(|n| n != gz_len) {
        return false;
    }
    if meta.sha256 == gz_sha256 {
        return true;
    }
    let Ok(file) = std::fs::File::open(path) else { return false };
    let mut unpacked = flate2::read::GzDecoder::new(BufReader::new(file)).take(NVD_MAX_UNPACKED + 1);
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 64 << 10];
    let mut total: u64 = 0;
    loop {
        match unpacked.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n as u64;
                hash.update(&buf[..n]);
            }
            Err(_) => return false,
        }
    }
    total <= NVD_MAX_UNPACKED && meta.size.map_or(true, |n| n == total) && hex::encode(hash.finalize()) == meta.sha256
}

/// One pass: every due source in order. Returns (source id, outcome) for each one tried.
pub async fn refresh_due<F, Fut>(pool: &SqlitePool, caps: &Caps, dir: &Path, list: &[Source], fetch: F) -> Vec<(String, Result<(usize, bool), String>)>
where
    F: Fn(String, PathBuf, u64) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let mut tried = Vec::new();
    for source in list {
        let rows = store::sources(pool).await;
        if !is_due(source, &rows, crate::util_time::now_secs()) {
            continue;
        }
        let outcome = refresh_one(pool, caps, dir, source, &fetch).await;
        match &outcome {
            Ok((n, truncated)) => tracing::info!("vulnerability source {} imported: {n} records{}", source.id, if *truncated { " (row cap reached)" } else { "" }),
            Err(e) => tracing::warn!("vulnerability source {} not updated: {e}", source.id),
        }
        if let Err(e) = store::record_attempt(pool, &source.id, &outcome).await {
            tracing::warn!("vulnerability source status not saved: {e}");
        }
        tried.push((source.id.clone(), outcome));
    }
    tried
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, updated: Option<f64>, error: Option<&str>, attempt: Option<f64>) -> store::SourceRow {
        store::SourceRow { id: id.into(), updated_at: updated, entries: 1, last_attempt: attempt, last_error: error.map(Into::into), truncated: false, manual_import_at: None }
    }

    #[test]
    fn lite_downloads_fewer_years() {
        let full = sources(&Caps::new(false), 2026, false, false);
        let lite = sources(&Caps::new(true), 2026, true, false);
        let years = |s: &[Source]| s.iter().filter(|s| matches!(s.kind, Kind::NvdYear(_))).count();
        assert_eq!(years(&full), (2026 - FIRST_YEAR + 1) as usize);
        assert_eq!(years(&lite), LITE_YEARS as usize);
        assert_eq!(full[0].kind, Kind::Kev);
        let order: Vec<&str> = full.iter().take(4).map(|s| s.id.as_str()).collect();
        assert_eq!(order, ["kev", "nvd_modified", "nvd_2026", "nvd_2025"], "newest first: at the row cap the oldest years are left out");
        assert!(lite.iter().any(|s| s.id == "osv_alpine") && !full.iter().any(|s| s.id == "osv_alpine"));
        assert!(full.iter().all(|s| s.url.starts_with("https://")));
    }

    #[test]
    fn cisa_ics_advisories_only_when_switched_on() {
        assert!(!sources(&Caps::new(false), 2026, true, false).iter().any(|s| s.id == CISA_ICS_ID), "off by default");
        let full = sources(&Caps::new(false), 2026, false, true);
        let lite = sources(&Caps::new(true), 2026, false, true);
        let cisa = |list: &[Source]| list.iter().find(|s| s.id == CISA_ICS_ID).map(|s| s.kind);
        assert_eq!(cisa(&full), Some(Kind::CisaIcs(FIRST_YEAR)));
        assert_eq!(cisa(&lite), Some(Kind::CisaIcs(2026 - LITE_YEARS + 1)), "Lite reads the recent years only");
        let now = 1_000_000_000.0;
        let source = full.iter().find(|s| s.id == CISA_ICS_ID).unwrap();
        assert!(is_due(source, &[], now));
        assert!(!is_due(source, &[row(CISA_ICS_ID, Some(now - DAY), None, None)], now));
        assert!(is_due(source, &[row(CISA_ICS_ID, Some(now - 4.0 * DAY), None, None)], now));
    }

    #[test]
    fn only_allowed_hosts_over_https() {
        for s in sources(&Caps::new(false), 2026, true, true) {
            assert!(allowed_url(&s.url), "{}", s.url);
        }
        for url in [
            "http://www.cisa.gov/feed.json",
            "https://evil.example/feed.json",
            "https://www.cisa.gov.evil.example/x",
            "https://user:pw@nvd.nist.gov/x",
            "https://nvd.nist.gov:8443/x",
            "https://github.com/cisagov/CSAF/archive/refs/heads/develop.zip",
            "file:///etc/passwd",
            "not a url",
        ] {
            assert!(!allowed_url(url), "{url}");
        }
    }

    #[test]
    fn import_feeds_are_the_official_files() {
        let caps = Caps::new(false);
        let all = sources(&caps, 2026, true, true);
        for feed in IMPORT_FEEDS {
            let year = (feed.feed == "nvd_year").then_some(2024);
            let source = import_source(&caps, 2026, feed.feed, year).unwrap_or_else(|| panic!("{}", feed.feed));
            assert_eq!(source.url, feed.url.replace("{year}", "2024"), "{}", feed.feed);
            assert!(all.iter().any(|s| s.id == source.id && s.url == source.url));
            assert!(allowed_url(&source.url));
            if let Some(meta) = feed.meta_url {
                assert_eq!(meta.replace("{year}", "2024"), source.url.replace(".json.gz", ".meta"));
            }
        }
        assert_eq!(import_source(&caps, 2026, "nvd_year", Some(2026)).map(|s| s.id), Some("nvd_2026".into()));
        for (feed, year) in [("nvd_year", None), ("nvd_year", Some(2027)), ("nvd_year", Some(FIRST_YEAR - 1)), ("kev", Some(2024)), ("cisa_ics", None), ("nvd_2024", None), ("other", None)] {
            assert!(import_source(&caps, 2026, feed, year).is_none(), "{feed} {year:?}");
        }
        assert!(import_source(&Caps::new(true), 2026, "nvd_year", Some(2020)).is_none(), "Lite keeps the recent years");
    }

    #[test]
    fn nvd_meta_files_are_parsed_strictly() {
        let text = "lastModifiedDate:2026-11-10T03:00:01-05:00\r\nsize:123\r\nzipSize:45\r\ngzSize:40\r\nsha256:ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789\r\n";
        let meta = parse_nvd_meta(text).unwrap();
        assert_eq!(meta, NvdMeta { sha256: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".into(), size: Some(123), gz_size: Some(40) });
        assert!(parse_nvd_meta("size:1").is_none(), "no sha256");
        assert!(parse_nvd_meta("sha256:abc").is_none());
        assert!(parse_nvd_meta(&text.replace("size:123", "size:x")).is_none());
        assert!(parse_nvd_meta(&format!("{text}<html>")).is_none());
    }

    #[test]
    fn due_rules() {
        let now = 1_000_000_000.0;
        let year = Source { id: "nvd_2024".into(), url: String::new(), kind: Kind::NvdYear(2024), max_bytes: 1 };
        let kev = Source { id: KEV_ID.into(), url: String::new(), kind: Kind::Kev, max_bytes: 1 };
        assert!(is_due(&year, &[], now), "never downloaded");
        let fresh_modified = row(NVD_MODIFIED_ID, Some(now - 3600.0), None, None);
        assert!(!is_due(&year, &[row("nvd_2024", Some(now - 10.0 * DAY), None, None), fresh_modified.clone()], now));
        assert!(is_due(&year, &[row("nvd_2024", Some(now - 31.0 * DAY), None, None), fresh_modified], now));
        assert!(is_due(&year, &[row("nvd_2024", Some(now - 10.0 * DAY), None, None), row(NVD_MODIFIED_ID, Some(now - 9.0 * DAY), None, None)], now), "modified gap");
        assert!(!is_due(&kev, &[row(KEV_ID, None, Some("HTTP 500"), Some(now - 60.0))], now), "retry waits");
        assert!(is_due(&kev, &[row(KEV_ID, Some(now - 2.0 * DAY), Some("HTTP 500"), Some(now - 2.0 * RETRY_AFTER))], now));
    }
}
