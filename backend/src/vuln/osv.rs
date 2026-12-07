// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! OSV records (one JSON per vulnerability inside the `<ecosystem>/all.zip` export) for the Linux
//! distributions whose data licence allows it (see `feeds::OSV_ECOSYSTEMS`). A record becomes a
//! `CveRecord` whose affected rows name the ecosystem release as vendor (`AlmaLinux:8`) and the
//! package as product, with `introduced`/`fixed`/`last_affected` events as version bounds.
//! The zip is read one entry at a time; an entry larger than `MAX_ENTRY_BYTES` is skipped.

use super::nvd::severity_word;
use super::version::Range;
use super::{Affected, CveRecord};
use serde::Deserialize;
use std::io::Read;

pub const SOURCE: &str = "osv";
const MAX_ENTRY_BYTES: u64 = 2 << 20;
const MAX_FIELD_CHARS: usize = 128;
const MAX_ALIASES: usize = 20;
const MAX_ROWS_PER_RECORD: usize = 400;

#[derive(Deserialize)]
struct Record {
    id: String,
    #[serde(default)]
    withdrawn: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    upstream: Vec<String>,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    published: String,
    #[serde(default)]
    affected: Vec<AffectedPkg>,
    #[serde(default)]
    database_specific: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Deserialize)]
struct AffectedPkg {
    #[serde(default)]
    package: Option<Package>,
    #[serde(default)]
    ranges: Vec<OsvRange>,
    #[serde(default)]
    ecosystem_specific: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Deserialize)]
struct Package {
    #[serde(default)]
    ecosystem: String,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct OsvRange {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    events: Vec<Event>,
}

#[derive(Deserialize, Default)]
struct Event {
    #[serde(default)]
    introduced: Option<String>,
    #[serde(default)]
    fixed: Option<String>,
    #[serde(default)]
    last_affected: Option<String>,
}

fn short(text: &str) -> Option<String> {
    let t = text.trim();
    (!t.is_empty() && t.chars().count() <= MAX_FIELD_CHARS && !t.chars().any(char::is_control)).then(|| t.to_string())
}

/// Ranges from the events of one ECOSYSTEM range: each `introduced` opens a range that the next
/// `fixed` or `last_affected` closes ("0" means from the first version).
fn ranges_of(events: &[Event]) -> Vec<Range> {
    let mut out = Vec::new();
    let mut open: Option<String> = None;
    for e in events {
        if let Some(start) = e.introduced.as_deref().and_then(short) {
            open = Some(if start == "0" { String::new() } else { start });
        } else if let Some(fixed) = e.fixed.as_deref().and_then(short) {
            out.push(Range { start_incl: open.take().unwrap_or_default(), end_excl: fixed, ..Default::default() });
        } else if let Some(last) = e.last_affected.as_deref().and_then(short) {
            out.push(Range { start_incl: open.take().unwrap_or_default(), end_incl: last, ..Default::default() });
        }
    }
    if let Some(start) = open {
        // introduced and never fixed: every later version
        out.push(Range { start_incl: start, ..Default::default() });
    }
    out
}

fn severity_of(r: &Record, a: &[AffectedPkg]) -> &'static str {
    let from = |m: &Option<serde_json::Map<String, serde_json::Value>>| m.as_ref().and_then(|m| m.get("severity")).and_then(|v| v.as_str()).map(severity_word);
    from(&r.database_specific).or_else(|| a.iter().find_map(|p| from(&p.ecosystem_specific))).unwrap_or("UNKNOWN")
}

/// The record as stored, keeping only packages of `ecosystem` (`AlmaLinux`, `Rocky Linux`,
/// `Alpine`); None for withdrawn records and records without such a package.
pub fn record_from_json(bytes: &[u8], ecosystem: &str, summary_chars: usize) -> Option<CveRecord> {
    let r: Record = serde_json::from_slice(bytes).ok()?;
    if r.withdrawn.is_some() {
        return None;
    }
    let mut affected = Vec::new();
    for pkg in &r.affected {
        let Some(p) = &pkg.package else { continue };
        let release_of = p.ecosystem.split_once(':').map(|(base, _)| base).unwrap_or(&p.ecosystem);
        if release_of != ecosystem {
            continue;
        }
        let (Some(vendor), Some(product)) = (short(&p.ecosystem), short(&p.name)) else { continue };
        for range in pkg.ranges.iter().filter(|r| r.kind == "ECOSYSTEM") {
            for range in ranges_of(&range.events) {
                if affected.len() < MAX_ROWS_PER_RECORD {
                    affected.push(Affected { source: SOURCE, part: "p".into(), vendor: vendor.clone(), product: product.clone(), range });
                }
            }
        }
    }
    if affected.is_empty() {
        return None;
    }
    let aliases: Vec<String> = r.aliases.iter().chain(&r.upstream).filter(|a| a.starts_with("CVE-")).filter_map(|a| short(a)).take(MAX_ALIASES).collect();
    Some(CveRecord {
        severity: severity_of(&r, &r.affected),
        id: short(&r.id)?,
        cvss: None,
        published: r.published.chars().take(10).collect(),
        summary: r.summary.chars().filter(|c| !c.is_control()).take(summary_chars).collect(),
        aliases: aliases.join(","),
        affected,
        rejected: false,
    })
}

/// Reads every entry of an OSV export zip, calling `each` with the records of `ecosystem`.
/// Returns the number of entries read.
pub fn for_each_in_zip(path: &std::path::Path, ecosystem: &str, summary_chars: usize, mut each: impl FnMut(CveRecord) -> Result<(), String>) -> Result<usize, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut zip = zip::ZipArchive::new(std::io::BufReader::new(file)).map_err(|e| format!("not a zip file: {e}"))?;
    let mut buf = Vec::new();
    let mut read = 0;
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(|e| format!("zip entry {i}: {e}"))?;
        if !entry.is_file() || !entry.name().ends_with(".json") || entry.size() > MAX_ENTRY_BYTES {
            continue;
        }
        buf.clear();
        // the declared size is not trusted: the read stops at the cap too
        (&mut entry).take(MAX_ENTRY_BYTES + 1).read_to_end(&mut buf).map_err(|e| format!("zip entry {i}: {e}"))?;
        read += 1;
        if buf.len() as u64 > MAX_ENTRY_BYTES {
            continue;
        }
        if let Some(record) = record_from_json(&buf, ecosystem, summary_chars) {
            each(record)?;
        }
    }
    Ok(read)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALSA: &str = r#"{"id": "ALSA-2024:0001", "summary": "httpd security update", "published": "2024-02-01T00:00:00Z",
        "upstream": ["CVE-2024-1111", "CVE-2024-2222"], "database_specific": {"severity": "Important"},
        "affected": [
          {"package": {"ecosystem": "AlmaLinux:8", "name": "httpd"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.4.37-60.el8"}]}]},
          {"package": {"ecosystem": "Debian:12", "name": "apache2"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.4.60-1"}]}]}
        ]}"#;

    #[test]
    fn keeps_only_the_ecosystem_asked_for() {
        let r = record_from_json(ALSA.as_bytes(), "AlmaLinux", 50).unwrap();
        assert_eq!(r.id, "ALSA-2024:0001");
        assert_eq!(r.aliases, "CVE-2024-1111,CVE-2024-2222");
        assert_eq!(r.affected.len(), 1);
        assert_eq!((r.affected[0].vendor.as_str(), r.affected[0].product.as_str(), r.affected[0].range.end_excl.as_str()), ("AlmaLinux:8", "httpd", "2.4.37-60.el8"));
        assert_eq!(r.severity, "HIGH", "Red Hat's \"Important\" is HIGH");
        assert!(record_from_json(ALSA.as_bytes(), "Alpine", 50).is_none());
        assert!(record_from_json(b"not json", "AlmaLinux", 50).is_none());
        let withdrawn = ALSA.replacen('{', r#"{"withdrawn": "2024-03-01T00:00:00Z", "#, 1);
        assert!(record_from_json(withdrawn.as_bytes(), "AlmaLinux", 50).is_none());
    }

    #[test]
    fn events_become_ranges() {
        let ev = |i: Option<&str>, f: Option<&str>, l: Option<&str>| Event { introduced: i.map(Into::into), fixed: f.map(Into::into), last_affected: l.map(Into::into) };
        let r = ranges_of(&[ev(Some("1.0"), None, None), ev(None, Some("1.2"), None), ev(Some("2.0"), None, None)]);
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].start_incl.as_str(), r[0].end_excl.as_str()), ("1.0", "1.2"));
        assert_eq!((r[1].start_incl.as_str(), r[1].end_excl.as_str()), ("2.0", ""));
        let last = ranges_of(&[ev(Some("0"), None, None), ev(None, None, Some("3.1"))]);
        assert_eq!((last[0].start_incl.as_str(), last[0].end_incl.as_str()), ("", "3.1"));
    }
}
