// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! CISA advisories as CSAF 2.0 JSON from CISA's own GitHub repository (cisagov/CSAF), used
//! because www.cisa.gov refuses automated downloads of its RSS feeds.
//!
//! Each folder (`FOLDERS`: IT and OT/ICS advisories) publishes a `changes.csv` (CSAF ROLIE
//! layout: `path,timestamp`, newest first). Both the list and the advisory files come from
//! raw.githubusercontent.com under the fixed base URL of the source; only the file name comes
//! from the list, and only when it matches `YYYY/name.json` with a plain name (no other path can
//! be built). No GitHub API call is made, so the 60 requests/hour API limit is not touched. At
//! most `MAX_FILES` files per folder are downloaded per run: those changed since the last good
//! run (with a day of overlap), the newest first.

use super::parse::{self, Parsed};
use serde_json::Value;

/// The advisory folders read under the source URL.
pub const FOLDERS: [&str; 2] = ["IT/white/", "OT/white/"];
pub const MAX_FILES: usize = 30;
/// Lines of `changes.csv` looked at (newest first).
const MAX_LINES: usize = 2_000;
const MAX_TREE_DEPTH: usize = 8;

/// One entry of `changes.csv`: the file path under the folder and when it changed.
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub path: String,
    pub changed: String,
}

/// `YYYY/name.json`, name of lower-case letters, digits and dashes only.
fn valid_path(path: &str) -> bool {
    let Some((year, file)) = path.split_once('/') else { return false };
    let Some(name) = file.strip_suffix(".json") else { return false };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (1..=64).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
}

/// Parses `changes.csv`. Lines that are not a valid path with a date are skipped; an answer
/// with no valid line at all (an HTML page, another format) is refused.
pub fn parse_changes(body: &[u8]) -> Result<Vec<Change>, String> {
    let text = std::str::from_utf8(body).map_err(|_| "not UTF-8 text".to_string())?;
    if text.trim_start().starts_with('<') {
        return Err("HTML answer instead of a change list".into());
    }
    let mut out = Vec::new();
    for line in text.lines().take(MAX_LINES) {
        let Some((path, when)) = line.split_once(',') else { continue };
        let (path, when) = (path.trim().trim_matches('"'), when.trim().trim_matches('"'));
        let changed = parse::normalize_date(when);
        if valid_path(path) && !changed.is_empty() {
            out.push(Change { path: path.to_string(), changed });
        }
    }
    if out.is_empty() {
        return Err("no advisory in the change list".into());
    }
    Ok(out)
}

/// The files to download: changed at or after `since` (when given), newest first, at most
/// `MAX_FILES`.
pub fn due_files(changes: &[Change], since: Option<&str>) -> Vec<Change> {
    let mut list: Vec<Change> = changes.iter().filter(|c| since.map_or(true, |s| c.changed.as_str() >= s)).cloned().collect();
    list.sort_by(|a, b| b.changed.cmp(&a.changed));
    list.truncate(MAX_FILES);
    list
}

fn s<'a>(v: &'a Value, pointer: &str) -> &'a str {
    v.pointer(pointer).and_then(Value::as_str).unwrap_or_default()
}

/// The highest CVSS base score of the document (v3 or v4).
fn max_score(doc: &Value) -> Option<f64> {
    doc.get("vulnerabilities")?
        .as_array()?
        .iter()
        .flat_map(|v| v.get("scores").and_then(Value::as_array).into_iter().flatten())
        .flat_map(|score| ["cvss_v3", "cvss_v4"].into_iter().filter_map(move |k| score.pointer(&format!("/{k}/baseScore")).and_then(Value::as_f64)))
        .filter(|s| (0.0..=10.0).contains(s))
        .reduce(f64::max)
}

/// "vendor:product" for every product_name branch under a vendor branch.
fn walk_products(branch: &Value, vendor: &str, depth: usize, out: &mut Vec<String>) {
    if depth > MAX_TREE_DEPTH || out.len() >= parse::MAX_PRODUCTS {
        return;
    }
    let name = s(branch, "/name");
    let (vendor, here) = match s(branch, "/category") {
        "vendor" => (name, None),
        "product_name" | "product_family" => (vendor, Some(name)),
        _ => (vendor, None),
    };
    if let Some(product) = here {
        let clean = |t: &str| parse::plain_text(t, parse::PRODUCT_CHARS / 2).to_lowercase().replace(':', " ");
        let entry = format!("{}:{}", clean(vendor), clean(product));
        if !vendor.is_empty() && !product.is_empty() && !out.contains(&entry) {
            out.push(entry);
        }
    }
    for child in branch.get("branches").and_then(Value::as_array).into_iter().flatten() {
        walk_products(child, vendor, depth + 1, out);
    }
}

/// The advisory's page: a `self` reference on www.cisa.gov, else any reference on
/// www.cisa.gov, else the document's own `self` link (the file in CISA's repository); only
/// `https://` links pass.
fn advisory_link(doc: &Value) -> String {
    let refs: Vec<(&str, String)> = doc
        .pointer("/document/references")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|r| (s(r, "/category"), parse::safe_link(s(r, "/url"))))
        .filter(|(_, url)| !url.is_empty())
        .collect();
    let on_cisa = |u: &str| u.starts_with("https://www.cisa.gov/");
    refs.iter()
        .find(|(c, u)| *c == "self" && on_cisa(u))
        .or_else(|| refs.iter().find(|(_, u)| on_cisa(u)))
        .or_else(|| refs.iter().find(|(c, _)| *c == "self"))
        .map(|(_, u)| u.clone())
        .unwrap_or_default()
}

/// One CSAF 2.0 document as an item.
pub fn parse_document(body: &[u8]) -> Result<Parsed, String> {
    let doc: Value = serde_json::from_slice(body).map_err(|_| "not JSON".to_string())?;
    if !s(&doc, "/document/csaf_version").starts_with("2.") {
        return Err("not a CSAF 2 document".into());
    }
    let id = s(&doc, "/document/tracking/id");
    let summary = doc
        .pointer("/document/notes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|n| s(n, "/category") == "summary")
        .map(|n| s(n, "/text"))
        .unwrap_or_default();
    let title = parse::plain_text(s(&doc, "/document/title"), parse::TITLE_CHARS);
    if title.is_empty() || id.is_empty() {
        return Err("advisory without a title or id".into());
    }
    let mut cves = Vec::new();
    for v in doc.get("vulnerabilities").and_then(Value::as_array).into_iter().flatten() {
        parse::find_cves(s(v, "/cve"), &mut cves);
    }
    let mut products = Vec::new();
    for b in doc.pointer("/product_tree/branches").and_then(Value::as_array).into_iter().flatten() {
        walk_products(b, "", 0, &mut products);
    }
    let summary = parse::plain_text(summary, parse::SUMMARY_CHARS);
    Ok(Parsed {
        external_id: id.chars().filter(|c| !c.is_control()).take(parse::EXTERNAL_ID_CHARS).collect(),
        title,
        link: advisory_link(&doc),
        published: parse::normalize_date(s(&doc, "/document/tracking/initial_release_date")),
        severity: max_score(&doc).and_then(parse::severity_of_score),
        summary: (!summary.is_empty()).then_some(summary),
        cves,
        products,
    })
}
