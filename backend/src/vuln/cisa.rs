// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! CISA ICS and ICS medical advisories (ICSA-…, ICSMA-…, session 19e): CISA publishes them as
//! CSAF 2.0 JSON files in its public repository (`csaf_files/OT/white/<year>/icsa-….json`). Omnia
//! downloads the repository archive (one fixed URL, `feeds::CISA_ICS_URL`), reads the advisory
//! files one at a time straight from the zip (never a whole file in memory, entry and total sizes
//! capped) and keeps the few fields it shows: advisory id, title, date, the CVE ids, and the
//! affected vendor / product names with their versions where the file states them.
//!
//! The advisories do not create findings: matching stays with the NVD names (`matcher`). A
//! finding whose CVE an advisory names shows that advisory (`attach`): "CISA advisory ICSA-…",
//! with the products and versions CISA lists, so a "probable" finding can be checked by hand.
//!
//! Every text comes from a downloaded file: control and formatting characters are removed and
//! lengths capped before anything is stored; ids are checked against their fixed shape.

use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{QueryBuilder, Sqlite, SqlitePool};
use std::collections::{HashMap, HashSet};
use std::io::{BufReader, Read};
use std::path::Path;
use std::sync::LazyLock;

/// One advisory file once unpacked (the largest of 2026 is about 1.4 MB).
const MAX_ENTRY_BYTES: u64 = 8 << 20;
/// Everything read from one archive, unpacked.
const MAX_UNPACKED_BYTES: u64 = 1 << 30;
const MAX_ADVISORIES: usize = 20_000;
const MAX_TITLE_CHARS: usize = 200;
const MAX_NAME_CHARS: usize = 128;
const MAX_VERSIONS_CHARS: usize = 200;
const MAX_CVES_PER_ADVISORY: usize = 300;
/// Product leaves read from one advisory's product tree, and how deep the tree is followed.
const MAX_LEAVES: usize = 5_000;
const MAX_DEPTH: usize = 12;
const BATCH: usize = 50;
const IN_CHUNK: usize = 500;
/// Per CVE in an answer: advisories shown, and products shown per advisory.
const MAX_SHOWN_ADVISORIES: usize = 5;
const MAX_SHOWN_PRODUCTS: usize = 5;

static ADVISORY_ID: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^ICS(?:M)?A-\d{2}-\d{3}-\d{2}[A-Z]?$").ok());
static CVE_ID: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^CVE-\d{4}-\d{4,9}$").ok());

fn matches(pattern: &LazyLock<Option<Regex>>, text: &str) -> bool {
    pattern.as_ref().is_some_and(|re| re.is_match(text))
}

/// Products kept per advisory (fewer in Lite).
pub fn max_products(lite: bool) -> usize {
    if lite {
        15
    } else {
        60
    }
}

/// One advisory as stored.
#[derive(Debug, Clone, PartialEq)]
pub struct Advisory {
    pub id: String,
    pub title: String,
    pub published: String,
    pub cves: Vec<String>,
    pub products: Vec<Product>,
}

/// One affected product of an advisory; `versions` is CISA's own text ("<=V2.9.4", "vers:all/*").
#[derive(Debug, Clone, PartialEq)]
pub struct Product {
    pub vendor: String,
    pub product: String,
    pub versions: String,
}

// --- the CSAF 2.0 fields read (everything else is skipped while parsing) ------------------------

#[derive(Deserialize)]
struct Csaf {
    document: Document,
    #[serde(default)]
    product_tree: Option<ProductTree>,
    #[serde(default)]
    vulnerabilities: Vec<Vulnerability>,
}

#[derive(Deserialize)]
struct Document {
    #[serde(default)]
    title: String,
    tracking: Tracking,
    #[serde(default)]
    distribution: Option<Distribution>,
}

#[derive(Deserialize)]
struct Tracking {
    id: String,
    #[serde(default)]
    initial_release_date: String,
}

#[derive(Deserialize)]
struct Distribution {
    #[serde(default)]
    tlp: Option<Tlp>,
}

#[derive(Deserialize)]
struct Tlp {
    #[serde(default)]
    label: String,
}

#[derive(Deserialize)]
struct ProductTree {
    #[serde(default)]
    branches: Vec<Branch>,
}

#[derive(Deserialize)]
struct Branch {
    #[serde(default)]
    category: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    branches: Vec<Branch>,
    #[serde(default)]
    product: Option<FullProduct>,
}

#[derive(Deserialize)]
struct FullProduct {
    #[serde(default)]
    product_id: String,
}

#[derive(Deserialize)]
struct Vulnerability {
    #[serde(default)]
    cve: Option<String>,
    #[serde(default)]
    product_status: Option<ProductStatus>,
}

#[derive(Deserialize)]
struct ProductStatus {
    #[serde(default)]
    known_affected: Vec<String>,
}

fn clean(text: &str, max: usize) -> String {
    crate::ot_assets::clean_text(text, max)
}

struct Leaf {
    vendor: String,
    product: String,
    version: String,
    product_id: String,
}

/// Follows the product tree: `vendor` > `product_name` > `product_version` / `product_version_range`.
fn collect(branches: &[Branch], vendor: &str, product: &str, depth: usize, out: &mut Vec<Leaf>) {
    if depth > MAX_DEPTH {
        return;
    }
    for b in branches {
        if out.len() >= MAX_LEAVES {
            return;
        }
        let (mut vendor, mut product, mut version) = (vendor, product, "");
        match b.category.as_str() {
            "vendor" => vendor = &b.name,
            "product_name" | "product_family" => product = &b.name,
            "product_version" | "product_version_range" => version = &b.name,
            _ => {}
        }
        if let Some(p) = &b.product {
            out.push(Leaf { vendor: vendor.to_string(), product: product.to_string(), version: version.to_string(), product_id: p.product_id.clone() });
        }
        collect(&b.branches, vendor, product, depth + 1, out);
    }
}

/// The affected products, one row per (vendor, product) with its versions joined. Only the
/// products a vulnerability lists as `known_affected`; every product when none is listed.
fn products_of(doc: &Csaf, max: usize) -> Vec<Product> {
    let mut leaves = Vec::new();
    if let Some(tree) = &doc.product_tree {
        collect(&tree.branches, "", "", 0, &mut leaves);
    }
    let affected: HashSet<&str> =
        doc.vulnerabilities.iter().filter_map(|v| v.product_status.as_ref()).flat_map(|s| s.known_affected.iter().map(String::as_str)).collect();
    let mut out: Vec<Product> = Vec::new();
    for leaf in &leaves {
        if !affected.is_empty() && !affected.contains(leaf.product_id.as_str()) {
            continue;
        }
        let (vendor, product, version) = (clean(&leaf.vendor, MAX_NAME_CHARS), clean(&leaf.product, MAX_NAME_CHARS), clean(&leaf.version, MAX_NAME_CHARS));
        if product.is_empty() {
            continue;
        }
        let row = match out.iter().position(|p| p.vendor == vendor && p.product == product) {
            Some(i) => &mut out[i],
            None if out.len() < max => {
                out.push(Product { vendor, product, versions: String::new() });
                let last = out.len() - 1;
                &mut out[last]
            }
            None => continue,
        };
        if version.is_empty() || row.versions.split(", ").any(|v| v == version) {
            continue;
        }
        if row.versions.chars().count() + version.chars().count() + 2 > MAX_VERSIONS_CHARS {
            if !row.versions.ends_with('…') {
                row.versions.push_str(", …");
            }
            continue;
        }
        if !row.versions.is_empty() {
            row.versions.push_str(", ");
        }
        row.versions.push_str(&version);
    }
    out
}

/// One CSAF document as an advisory. `None`: not a public ICSA / ICSMA advisory, or not CSAF.
pub fn parse<R: Read>(reader: R, max_products: usize) -> Option<Advisory> {
    let doc: Csaf = serde_json::from_reader(reader).ok()?;
    let id = doc.document.tracking.id.trim().to_ascii_uppercase();
    if !matches(&ADVISORY_ID, &id) {
        return None;
    }
    // only what CISA marked public (the folder read is `white`; the label is checked when present)
    if let Some(label) = doc.document.distribution.as_ref().and_then(|d| d.tlp.as_ref()).map(|t| t.label.to_ascii_uppercase()) {
        if !label.is_empty() && label != "WHITE" && label != "CLEAR" {
            return None;
        }
    }
    let mut cves: Vec<String> = Vec::new();
    for v in &doc.vulnerabilities {
        let Some(cve) = v.cve.as_deref().map(|c| c.trim().to_ascii_uppercase()) else { continue };
        if matches(&CVE_ID, &cve) && !cves.contains(&cve) && cves.len() < MAX_CVES_PER_ADVISORY {
            cves.push(cve);
        }
    }
    Some(Advisory {
        title: clean(&doc.document.title, MAX_TITLE_CHARS),
        published: doc.document.tracking.initial_release_date.chars().filter(|c| c.is_ascii_digit() || *c == '-').take(10).collect(),
        products: products_of(&doc, max_products),
        cves,
        id,
    })
}

/// Whether a zip entry is an advisory file of a year from `first_year` on:
/// `<anything>/csaf_files/OT/white/<year>/icsa-….json` or `…/icsma-….json`.
fn is_advisory_entry(name: &str, first_year: i32) -> bool {
    let parts: Vec<&str> = name.split('/').collect();
    let [.., root, ot, white, year, file] = parts[..] else { return false };
    if (root, ot, white) != ("csaf_files", "OT", "white") || year.len() != 4 {
        return false;
    }
    let file = file.to_ascii_lowercase();
    year.parse::<i32>().is_ok_and(|y| y >= first_year) && file.ends_with(".json") && (file.starts_with("icsa-") || file.starts_with("icsma-"))
}

/// Reads every advisory file of the archive, calling `each` with the advisories it holds. Returns
/// how many advisory files were read.
pub fn for_each_in_zip(path: &Path, first_year: i32, max_products: usize, mut each: impl FnMut(Advisory) -> Result<(), String>) -> Result<usize, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut zip = zip::ZipArchive::new(BufReader::new(file)).map_err(|e| format!("not a zip file: {e}"))?;
    let mut read = 0;
    let mut unpacked: u64 = 0;
    for i in 0..zip.len() {
        let entry = zip.by_index(i).map_err(|e| format!("zip entry {i}: {e}"))?;
        if !entry.is_file() || entry.size() > MAX_ENTRY_BYTES || !is_advisory_entry(entry.name(), first_year) {
            continue;
        }
        unpacked += entry.size();
        if unpacked > MAX_UNPACKED_BYTES {
            return Err("archive larger than expected once unpacked".into());
        }
        read += 1;
        // the declared size is not trusted: the read stops at the cap too (a cut file does not parse)
        if let Some(advisory) = parse(BufReader::with_capacity(32 << 10, entry.take(MAX_ENTRY_BYTES)), max_products) {
            each(advisory)?;
        }
    }
    Ok(read)
}

// --- storage -----------------------------------------------------------------------------------

/// The advisory tables (part of `store::ensure_tables`).
pub const SCHEMA: [&str; 5] = [
    "CREATE TABLE IF NOT EXISTS vuln_cisa_advisories (id TEXT PRIMARY KEY, title TEXT NOT NULL DEFAULT '', \
     published TEXT NOT NULL DEFAULT '', imported_at REAL NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS vuln_cisa_advisory_cves (cve_id TEXT NOT NULL, advisory_id TEXT NOT NULL, PRIMARY KEY (cve_id, advisory_id)) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS idx_vuln_cisa_cves_advisory ON vuln_cisa_advisory_cves (advisory_id)",
    "CREATE TABLE IF NOT EXISTS vuln_cisa_advisory_products (advisory_id TEXT NOT NULL, vendor TEXT NOT NULL DEFAULT '', \
     product TEXT NOT NULL DEFAULT '', versions TEXT NOT NULL DEFAULT '')",
    "CREATE INDEX IF NOT EXISTS idx_vuln_cisa_products_advisory ON vuln_cisa_advisory_products (advisory_id)",
];

async fn store_batch(pool: &SqlitePool, batch: &[Advisory], run: f64) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    for a in batch {
        sqlx::query("INSERT OR REPLACE INTO vuln_cisa_advisories (id, title, published, imported_at) VALUES (?, ?, ?, ?)")
            .bind(&a.id)
            .bind(&a.title)
            .bind(&a.published)
            .bind(run)
            .execute(&mut *tx)
            .await?;
        for table in ["vuln_cisa_advisory_cves", "vuln_cisa_advisory_products"] {
            sqlx::query(&format!("DELETE FROM {table} WHERE advisory_id = ?")).bind(&a.id).execute(&mut *tx).await?;
        }
        for cve in &a.cves {
            sqlx::query("INSERT OR IGNORE INTO vuln_cisa_advisory_cves (cve_id, advisory_id) VALUES (?, ?)").bind(cve).bind(&a.id).execute(&mut *tx).await?;
        }
        for p in &a.products {
            sqlx::query("INSERT INTO vuln_cisa_advisory_products (advisory_id, vendor, product, versions) VALUES (?, ?, ?, ?)")
                .bind(&a.id)
                .bind(&p.vendor)
                .bind(&p.product)
                .bind(&p.versions)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await
}

/// Drops the advisories the archive no longer holds (not seen by the import that ran at `run`).
async fn drop_stale(pool: &SqlitePool, run: f64) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    for table in ["vuln_cisa_advisory_cves", "vuln_cisa_advisory_products"] {
        sqlx::query(&format!("DELETE FROM {table} WHERE advisory_id IN (SELECT id FROM vuln_cisa_advisories WHERE imported_at < ?)")).bind(run).execute(&mut *tx).await?;
    }
    sqlx::query("DELETE FROM vuln_cisa_advisories WHERE imported_at < ?").bind(run).execute(&mut *tx).await?;
    tx.commit().await
}

/// Imports the downloaded archive: a blocking reader hands batches to the writer through a small
/// bounded channel (at most two batches wait in memory). Returns (advisories stored, cut at the
/// cap). An archive without a single advisory is an error (a changed layout or an error page):
/// what was stored before stays.
pub async fn import_zip(pool: &SqlitePool, path: std::path::PathBuf, first_year: i32, lite: bool) -> Result<(usize, bool), String> {
    let run = crate::util_time::now_secs();
    let max = max_products(lite);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<Advisory>>(2);
    let reader = tokio::task::spawn_blocking(move || {
        let mut batch = Vec::with_capacity(BATCH);
        let mut kept = 0usize;
        let mut truncated = false;
        for_each_in_zip(&path, first_year, max, |advisory| {
            if kept >= MAX_ADVISORIES {
                truncated = true;
                return Ok(());
            }
            kept += 1;
            batch.push(advisory);
            if batch.len() >= BATCH {
                tx.blocking_send(std::mem::replace(&mut batch, Vec::with_capacity(BATCH))).map_err(|_| "import stopped".to_string())?;
            }
            Ok(())
        })?;
        if !batch.is_empty() {
            tx.blocking_send(batch).map_err(|_| "import stopped".to_string())?;
        }
        Ok::<(usize, bool), String>((kept, truncated))
    });
    let mut failed = None;
    while let Some(batch) = rx.recv().await {
        if let Err(e) = store_batch(pool, &batch, run).await {
            failed = Some(format!("storage error: {e}"));
            break;
        }
    }
    drop(rx);
    let read = reader.await.map_err(|e| e.to_string())?;
    if let Some(e) = failed {
        return Err(e);
    }
    let (kept, truncated) = read?;
    if kept == 0 {
        return Err("no advisory in the archive".into());
    }
    drop_stale(pool, run).await.map_err(|e| format!("storage error: {e}"))?;
    Ok((kept, truncated))
}

// --- lookups -----------------------------------------------------------------------------------

async fn stored(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vuln_cisa_advisories'").fetch_optional(pool).await?;
    Ok(found.is_some())
}

/// The advisories that name each CVE of `cve_ids`, newest first:
/// `cve -> [{id, title, published, products: [{vendor, product, versions}], products_more}]`.
pub async fn for_cves(pool: &SqlitePool, cve_ids: &[String]) -> Result<HashMap<String, Vec<Value>>, sqlx::Error> {
    let mut out: HashMap<String, Vec<Value>> = HashMap::new();
    if cve_ids.is_empty() || !stored(pool).await? {
        return Ok(out);
    }
    let mut links: Vec<(String, String, String, String)> = Vec::new();
    for chunk in cve_ids.chunks(IN_CHUNK) {
        let mut q = QueryBuilder::<Sqlite>::new(
            "SELECT c.cve_id, a.id, a.title, a.published FROM vuln_cisa_advisory_cves c JOIN vuln_cisa_advisories a ON a.id = c.advisory_id WHERE c.cve_id IN (",
        );
        let mut list = q.separated(", ");
        for id in chunk {
            list.push_bind(id);
        }
        q.push(") ORDER BY a.published DESC, a.id DESC");
        links.extend(q.build_query_as::<(String, String, String, String)>().fetch_all(pool).await?);
    }
    let mut advisory_ids: Vec<String> = links.iter().map(|(_, id, _, _)| id.clone()).collect();
    advisory_ids.sort();
    advisory_ids.dedup();
    let mut products: HashMap<String, Vec<Value>> = HashMap::new();
    let mut more: HashMap<String, usize> = HashMap::new();
    for chunk in advisory_ids.chunks(IN_CHUNK) {
        let mut q = QueryBuilder::<Sqlite>::new("SELECT advisory_id, vendor, product, versions FROM vuln_cisa_advisory_products WHERE advisory_id IN (");
        let mut list = q.separated(", ");
        for id in chunk {
            list.push_bind(id);
        }
        q.push(") ORDER BY rowid");
        for (advisory, vendor, product, versions) in q.build_query_as::<(String, String, String, String)>().fetch_all(pool).await? {
            let shown = products.entry(advisory.clone()).or_default();
            if shown.len() < MAX_SHOWN_PRODUCTS {
                shown.push(json!({ "vendor": vendor, "product": product, "versions": versions }));
            } else {
                *more.entry(advisory).or_default() += 1;
            }
        }
    }
    for (cve, id, title, published) in links {
        let list = out.entry(cve).or_default();
        if list.len() < MAX_SHOWN_ADVISORIES {
            list.push(json!({ "id": id, "title": title, "published": published,
                              "products": products.get(&id).cloned().unwrap_or_default(), "products_more": more.get(&id).copied().unwrap_or(0) }));
        }
    }
    Ok(out)
}

/// Gives every finding of `items` (objects with a `cve_id`) its `advisories` list (empty when no
/// advisory names the CVE, or none was downloaded).
pub async fn attach(pool: &SqlitePool, items: &mut [Value]) -> Result<(), sqlx::Error> {
    let mut ids: Vec<String> = items.iter().filter_map(|i| i["cve_id"].as_str().map(str::to_string)).collect();
    ids.sort();
    ids.dedup();
    let found = for_cves(pool, &ids).await?;
    for item in items {
        let list = item["cve_id"].as_str().and_then(|cve| found.get(cve)).cloned().unwrap_or_default();
        if let Some(object) = item.as_object_mut() {
            object.insert("advisories".into(), Value::Array(list));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ICSA: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/cisa_csaf/icsa-99-004-01.json"));
    const ICSMA: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/cisa_csaf/icsma-99-011-01.json"));

    #[test]
    fn an_advisory_keeps_id_title_cves_and_affected_products() {
        let a = parse(ICSA.as_bytes(), 60).unwrap();
        assert_eq!(a.id, "ICSA-99-004-01");
        assert_eq!(a.title, "Example Automation PLC-500 and HMI Panel");
        assert_eq!(a.published, "2099-01-04");
        assert_eq!(a.cves, ["CVE-2099-5001", "CVE-2099-5002"], "each CVE once, in file order");
        // only the products a vulnerability lists as affected; the fixed version is left out
        assert_eq!(
            a.products,
            [
                Product { vendor: "Example Automation".into(), product: "PLC-500".into(), versions: "<V2.9.4, 3.0.0".into() },
                Product { vendor: "Example Automation".into(), product: "HMI Panel 7".into(), versions: "vers:all/*".into() },
            ]
        );
    }

    #[test]
    fn a_medical_advisory_is_read_the_same_way() {
        let a = parse(ICSMA.as_bytes(), 60).unwrap();
        assert_eq!((a.id.as_str(), a.cves.len(), a.products.len()), ("ICSMA-99-011-01", 1, 1));
        assert_eq!(a.products[0].vendor, "Example Medical");
        assert_eq!(a.products[0].versions, "", "a product named without a version keeps none");
    }

    #[test]
    fn texts_are_cleaned_capped_and_ids_checked() {
        let doc = |id: &str, tlp: &str, title: &str, cve: &str| {
            json!({ "document": { "title": title, "tracking": { "id": id, "initial_release_date": "2099-02-03T07:00:00Z<script>" },
                                  "distribution": { "tlp": { "label": tlp } } },
                    "product_tree": { "branches": [{ "category": "vendor", "name": "V\u{202e}endor\u{0}", "branches": [
                        { "category": "product_name", "name": "P".repeat(500), "product": { "product_id": "P1" } }] }] },
                    "vulnerabilities": [{ "cve": cve }, { "cve": cve }, { "cve": "not-a-cve" }, {}] })
            .to_string()
        };
        let a = parse(doc("icsa-99-034-02", "WHITE", &"T".repeat(900), "cve-2099-0001").as_bytes(), 60).unwrap();
        assert_eq!(a.id, "ICSA-99-034-02", "ids are stored upper case");
        assert_eq!(a.title.chars().count(), MAX_TITLE_CHARS);
        assert_eq!(a.published, "2099-02-03");
        assert_eq!(a.cves, ["CVE-2099-0001"]);
        assert_eq!(a.products[0].vendor, "Vendor", "control and direction characters are removed");
        assert_eq!(a.products[0].product.chars().count(), MAX_NAME_CHARS);
        for (id, tlp) in [("ICSA-99-034-02", "AMBER"), ("AA-99-034", "WHITE"), ("ICSA-99-034-02<b>", "WHITE"), ("", "WHITE")] {
            assert!(parse(doc(id, tlp, "t", "CVE-2099-0001").as_bytes(), 60).is_none(), "{id} {tlp}");
        }
        assert!(parse(&b"<html>error</html>"[..], 60).is_none());
        assert!(parse(&br#"{"document": {"title": "cut""#[..], 60).is_none());
    }

    #[test]
    fn products_and_versions_are_capped() {
        let versions: Vec<Value> = (0..200).map(|i| json!({ "category": "product_version", "name": format!("1.0.{i}"), "product": { "product_id": format!("V{i}") } })).collect();
        let products: Vec<Value> = (0..100).map(|i| json!({ "category": "product_name", "name": format!("Model {i}"), "product": { "product_id": format!("M{i}") } })).collect();
        let doc = json!({ "document": { "title": "t", "tracking": { "id": "ICSA-99-100-01" } },
            "product_tree": { "branches": [{ "category": "vendor", "name": "Vendor", "branches": [{ "category": "product_name", "name": "Many versions", "branches": versions }] },
                                           { "category": "vendor", "name": "Vendor", "branches": products }] } })
        .to_string();
        let full = parse(doc.as_bytes(), 60).unwrap();
        assert_eq!(full.products.len(), 60);
        assert!(full.products[0].versions.chars().count() <= MAX_VERSIONS_CHARS + 3 && full.products[0].versions.ends_with('…'));
        assert_eq!(parse(doc.as_bytes(), max_products(true)).unwrap().products.len(), 15, "fewer in Lite");
        assert!(full.cves.is_empty(), "an advisory without a CVE is kept, linked to nothing");
    }

    #[test]
    fn only_advisory_files_of_the_wanted_years_are_read() {
        assert!(is_advisory_entry("CSAF-develop/csaf_files/OT/white/2024/icsa-24-004-01.json", 2010));
        assert!(is_advisory_entry("CSAF-develop/csaf_files/OT/white/2024/ICSMA-24-011-01.json", 2024));
        for name in [
            "CSAF-develop/csaf_files/OT/white/2024/icsa-24-004-01.json.asc",
            "CSAF-develop/csaf_files/OT/white/2024/icsa-24-004-01.json.sha512",
            "CSAF-develop/csaf_files/OT/white/2019/icsa-19-004-01.json",
            "CSAF-develop/csaf_files/IT/white/2024/aa24-004a.json",
            "CSAF-develop/csaf_files/OT/amber/2024/icsa-24-004-01.json",
            "CSAF-develop/csaf_files/OT/white/2024/sub/icsa-24-004-01.json",
            "CSAF-develop/csaf_files/OT/white/changes.csv",
            "icsa-24-004-01.json",
        ] {
            assert!(!is_advisory_entry(name, 2020), "{name}");
        }
    }
}
