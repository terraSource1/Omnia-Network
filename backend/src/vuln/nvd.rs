// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! NVD CVE JSON 2.0 feed records (`nvdcve-2.0-<year>.json.gz`, `-modified`) turned into the few
//! fields matching needs: id, severity, score, publication date, a short summary and the
//! vulnerable CPE matches (part, vendor, product, version or version range). Everything else of a
//! record is skipped while it is read.

use super::version::Range;
use super::{Affected, CveRecord};
use serde::Deserialize;

/// The source column of NVD rows.
pub const SOURCE: &str = "nvd";
const MAX_FIELD_CHARS: usize = 128;
/// CPE matches kept per CVE (a few list thousands of hardware models).
const MAX_MATCHES_PER_CVE: usize = 400;

#[derive(Deserialize)]
pub struct Item {
    cve: Cve,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cve {
    id: String,
    #[serde(default)]
    published: String,
    #[serde(default)]
    vuln_status: String,
    #[serde(default)]
    descriptions: Vec<LangText>,
    #[serde(default)]
    metrics: Metrics,
    #[serde(default)]
    configurations: Vec<Config>,
}

#[derive(Deserialize)]
struct LangText {
    #[serde(default)]
    lang: String,
    #[serde(default)]
    value: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Metrics {
    #[serde(default)]
    cvss_metric_v40: Vec<Metric>,
    #[serde(default)]
    cvss_metric_v31: Vec<Metric>,
    #[serde(default)]
    cvss_metric_v30: Vec<Metric>,
    #[serde(default)]
    cvss_metric_v2: Vec<Metric>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metric {
    cvss_data: CvssData,
    /// CVSS v2 keeps the severity next to the data.
    #[serde(default)]
    base_severity: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CvssData {
    #[serde(default)]
    base_score: Option<f64>,
    #[serde(default)]
    base_severity: Option<String>,
}

#[derive(Deserialize)]
struct Config {
    #[serde(default)]
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Node {
    #[serde(default)]
    cpe_match: Vec<CpeMatch>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CpeMatch {
    #[serde(default)]
    vulnerable: bool,
    #[serde(default)]
    criteria: String,
    #[serde(default)]
    version_start_including: Option<String>,
    #[serde(default)]
    version_start_excluding: Option<String>,
    #[serde(default)]
    version_end_including: Option<String>,
    #[serde(default)]
    version_end_excluding: Option<String>,
}

/// The fixed severity words; anything else from the feed is "UNKNOWN".
pub fn severity_word(raw: &str) -> &'static str {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => "CRITICAL",
        // Red Hat and the RHEL rebuilds (AlmaLinux, Rocky Linux) say Important
        "HIGH" | "IMPORTANT" => "HIGH",
        "MEDIUM" | "MODERATE" => "MEDIUM",
        "LOW" => "LOW",
        _ => "UNKNOWN",
    }
}

fn severity_of(m: &Metrics) -> (&'static str, Option<f64>) {
    let best = [&m.cvss_metric_v40, &m.cvss_metric_v31, &m.cvss_metric_v30, &m.cvss_metric_v2].into_iter().find_map(|list| list.first());
    match best {
        Some(metric) => {
            let word = metric.cvss_data.base_severity.as_deref().or(metric.base_severity.as_deref()).unwrap_or("");
            let score = metric.cvss_data.base_score.filter(|s| s.is_finite() && (0.0..=10.0).contains(s));
            (severity_word(word), score)
        }
        None => ("UNKNOWN", None),
    }
}

/// Splits a CPE 2.3 name on its unescaped colons and removes the escapes.
fn cpe_fields(cpe: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = cpe.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            ':' => fields.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    fields.push(current);
    fields
}

fn clean(text: &str) -> Option<String> {
    let t = text.trim().to_ascii_lowercase();
    (!t.is_empty() && t.chars().count() <= MAX_FIELD_CHARS && !t.chars().any(char::is_control)).then_some(t)
}

/// (part, vendor, product, version) of `cpe:2.3:<part>:<vendor>:<product>:<version>:<update>:...`;
/// the version is empty for `*` and the update is appended (`12.3` + `r12` → `12.3r12`).
/// Hardware (`h`) is listed by model with version `-`: kept with an empty version (any), so a
/// CPU model can be matched (session 15, its findings are `probable`). None for other parts,
/// `-` versions of software and firmware, and unreadable names.
pub fn parse_cpe(cpe: &str) -> Option<(String, String, String, String)> {
    let f = cpe_fields(cpe);
    if f.len() < 7 || f[0] != "cpe" || f[1] != "2.3" {
        return None;
    }
    let part = match f[2].as_str() {
        "a" | "o" | "h" => f[2].clone(),
        _ => return None,
    };
    let (vendor, product) = (clean(&f[3])?, clean(&f[4])?);
    let version = match f[5].as_str() {
        "*" => String::new(),
        "-" if part == "h" => String::new(),
        "-" | "" => return None,
        v => {
            let update = f[6].as_str();
            let joined = if update == "*" || update == "-" || update.is_empty() { v.to_string() } else { format!("{v}{update}") };
            clean(&joined)?
        }
    };
    Some((part, vendor, product, version))
}

fn bound(raw: &Option<String>) -> String {
    raw.as_deref().and_then(clean).unwrap_or_default()
}

/// One feed record as stored; `summary_chars` 0 keeps no summary (Lite).
pub fn record(item: Item, summary_chars: usize) -> CveRecord {
    let cve = item.cve;
    let (severity, cvss) = severity_of(&cve.metrics);
    let summary = if summary_chars == 0 {
        String::new()
    } else {
        let english = cve.descriptions.iter().find(|d| d.lang == "en").or(cve.descriptions.first());
        english.map(|d| d.value.chars().filter(|c| !c.is_control()).take(summary_chars).collect()).unwrap_or_default()
    };
    let mut affected = Vec::new();
    for m in cve.configurations.iter().flat_map(|c| &c.nodes).flat_map(|n| &n.cpe_match).filter(|m| m.vulnerable) {
        if affected.len() >= MAX_MATCHES_PER_CVE {
            break;
        }
        let Some((part, vendor, product, version)) = parse_cpe(&m.criteria) else { continue };
        let range = Range {
            exact: version,
            start_incl: bound(&m.version_start_including),
            start_excl: bound(&m.version_start_excluding),
            end_incl: bound(&m.version_end_including),
            end_excl: bound(&m.version_end_excluding),
        };
        let row = Affected { source: SOURCE, part, vendor, product, range };
        if !affected.contains(&row) {
            affected.push(row);
        }
    }
    CveRecord {
        rejected: cve.vuln_status.eq_ignore_ascii_case("Rejected"),
        id: cve.id.chars().take(MAX_FIELD_CHARS).collect(),
        severity,
        cvss,
        published: cve.published.chars().take(10).collect(),
        summary,
        aliases: String::new(),
        affected,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpe_names() {
        assert_eq!(
            parse_cpe("cpe:2.3:o:cisco:ios:15.2\\(4\\)e10:*:*:*:*:*:*:*"),
            Some(("o".into(), "cisco".into(), "ios".into(), "15.2(4)e10".into()))
        );
        assert_eq!(parse_cpe("cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*").unwrap().3, "");
        assert_eq!(parse_cpe("cpe:2.3:o:juniper:junos:12.3:r12:*:*:*:*:*:*").unwrap().3, "12.3r12");
        assert!(parse_cpe("cpe:2.3:a:x:y:-:*:*:*:*:*:*:*").is_none());
        assert_eq!(parse_cpe("cpe:2.3:h:intel:core_i7-8700:-:*:*:*:*:*:*:*"), Some(("h".into(), "intel".into(), "core_i7-8700".into(), String::new())));
        assert!(parse_cpe("cpe:/a:x:y:1.0").is_none());
    }

    #[test]
    fn a_record_keeps_only_vulnerable_matches() {
        let json = r#"{"cve": {"id": "CVE-2024-0001", "published": "2024-01-02T10:00:00.000", "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "es", "value": "x"}, {"lang": "en", "value": "Overflow\nin thing"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
            "configurations": [{"nodes": [{"operator": "AND", "cpeMatch": [
                {"vulnerable": true, "criteria": "cpe:2.3:a:vendor:app:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.0"},
                {"vulnerable": false, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}]}]}}"#;
        let r = record(serde_json::from_str(json).unwrap(), 10);
        assert_eq!((r.id.as_str(), r.severity, r.cvss, r.published.as_str()), ("CVE-2024-0001", "CRITICAL", Some(9.8), "2024-01-02"));
        assert_eq!(r.summary, "Overflowin");
        assert_eq!(r.affected.len(), 1);
        assert_eq!(r.affected[0].range.end_excl, "2.0");
        assert!(!r.rejected);
        let v2 = r#"{"cve": {"id": "CVE-2010-1", "vulnStatus": "Rejected", "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 5.0}, "baseSeverity": "MEDIUM"}]}}}"#;
        let r = record(serde_json::from_str(v2).unwrap(), 0);
        assert_eq!((r.severity, r.rejected, r.summary.as_str()), ("MEDIUM", true, ""));
    }
}
