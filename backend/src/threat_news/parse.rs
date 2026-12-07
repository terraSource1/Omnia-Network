// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Parsing of a downloaded feed into plain-text items. Everything here is attacker data:
//! - XML is read as a stream (quick-xml) and refused when it carries a DTD (no entity of any
//!   kind is expanded besides the five predefined ones and character references: no XXE, no
//!   "billion laughs"); nesting depth, item count and text sizes are capped;
//! - HTML is stripped from every text field (summaries are stored as plain text), control
//!   characters removed and lengths capped;
//! - a link is kept only when it is an absolute `https://` URL;
//! - an HTML page, an unknown document or a feed without items is refused as a whole, so the
//!   stored items stay as they were.

use super::sources::Format;
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use serde_json::Value;

pub const MAX_ITEMS: usize = 500;
pub const MAX_DEPTH: usize = 64;
pub const TITLE_CHARS: usize = 300;
pub const SUMMARY_CHARS: usize = 600;
pub const LINK_CHARS: usize = 500;
pub const EXTERNAL_ID_CHARS: usize = 300;
pub const MAX_CVES: usize = 50;
pub const MAX_PRODUCTS: usize = 20;
pub const PRODUCT_CHARS: usize = 120;
/// Raw text kept per field while reading (before HTML is stripped).
const FIELD_BYTES: usize = 64 << 10;

/// One item as read from a feed, already cleaned.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Parsed {
    pub external_id: String,
    pub title: String,
    pub link: String,
    /// `YYYY-MM-DDTHH:MM:SSZ` (UTC); empty when the feed gave no readable date.
    pub published: String,
    pub severity: Option<String>,
    pub summary: Option<String>,
    pub cves: Vec<String>,
    pub products: Vec<String>,
}

/// Parses a whole download of `format`. Any structural problem refuses it.
pub fn parse(format: Format, body: &[u8]) -> Result<Vec<Parsed>, String> {
    let text = std::str::from_utf8(body).map_err(|_| "not UTF-8 text".to_string())?;
    let head = text.trim_start_matches('\u{feff}').trim_start();
    if head.is_empty() {
        return Err("empty answer".into());
    }
    let lower: String = head.chars().take(64).collect::<String>().to_ascii_lowercase();
    if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
        return Err("HTML answer instead of a feed".into());
    }
    let items = match format {
        Format::Rss | Format::Atom => parse_xml(head)?,
        Format::EuvdJson => parse_euvd(head)?,
        Format::GithubJson => parse_github(head)?,
        Format::Csaf => vec![super::csaf::parse_document(head.as_bytes())?],
        Format::Kev => return Err("the KEV catalogue is read from the vulnerability database".into()),
    };
    if items.is_empty() {
        return Err("no items in the feed".into());
    }
    Ok(items)
}

// ---------- text cleaning ----------

fn decode_entity(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" | "#39" => Some('\''),
        "nbsp" => Some(' '),
        _ => {
            let num = name.strip_prefix('#')?;
            let code = match num.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => num.parse().ok()?,
            };
            char::from_u32(code)
        }
    }
}

/// Decodes the common HTML entities (unknown ones stay as written).
fn decode_entities(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        let decoded = tail[1..].find(';').filter(|end| *end <= 10).and_then(|end| decode_entity(&tail[1..1 + end]).map(|c| (c, end + 2)));
        match decoded {
            Some((c, used)) => {
                out.push(c);
                rest = &tail[used..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Plain text of an HTML fragment: tags removed (with the content of script/style), entities
/// decoded, control characters dropped, whitespace collapsed, at most `max` characters.
pub fn plain_text(html: &str, max: usize) -> String {
    let mut stripped = String::with_capacity(html.len().min(FIELD_BYTES));
    let mut rest = html;
    while let Some(at) = rest.find('<') {
        stripped.push_str(&rest[..at]);
        let tail = &rest[at..];
        let lower: String = tail.chars().take(8).collect::<String>().to_ascii_lowercase();
        let skip_until = if lower.starts_with("<script") {
            Some("</script")
        } else if lower.starts_with("<style") {
            Some("</style")
        } else if lower.starts_with("<!--") {
            Some("-->")
        } else {
            None
        };
        if let Some(end_tag) = skip_until {
            let found = tail.to_ascii_lowercase().find(end_tag);
            rest = match found.and_then(|i| tail[i..].find('>').map(|j| i + j + 1)) {
                Some(end) => &tail[end..],
                None => "",
            };
            stripped.push(' ');
            continue;
        }
        match tail.find('>') {
            Some(end) => {
                stripped.push(' ');
                rest = &tail[end + 1..];
            }
            // a lone '<' is text
            None => {
                stripped.push_str("&lt;");
                rest = &tail[1..];
            }
        }
    }
    stripped.push_str(rest);
    let decoded = decode_entities(&stripped);
    let mut out = String::new();
    let mut count = 0;
    let mut space = false;
    let mut truncated = false;
    for c in decoded.chars() {
        if c.is_whitespace() || c.is_control() {
            space = !out.is_empty();
            continue;
        }
        // bidi overrides can make text read differently than it is stored
        if matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            continue;
        }
        if count + usize::from(space) >= max {
            truncated = true;
            break;
        }
        if space {
            out.push(' ');
            count += 1;
            space = false;
        }
        out.push(c);
        count += 1;
    }
    if truncated && max > 1 {
        out.pop();
        out.push('…');
    }
    out
}

/// The link when it is an absolute `https://` URL with a host and no credentials, else empty.
pub fn safe_link(raw: &str) -> String {
    let raw = raw.trim();
    if raw.len() > LINK_CHARS || raw.chars().any(|c| c.is_whitespace() || c.is_control()) || !raw.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) {
        return String::new();
    }
    match url::Url::parse(raw) {
        Ok(u) if u.scheme() == "https" && u.host_str().is_some_and(|h| !h.is_empty()) && u.username().is_empty() && u.password().is_none() => {
            let s = u.to_string();
            if s.len() <= LINK_CHARS && !s.chars().any(|c| c.is_control() || c.is_whitespace()) {
                s
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

/// CVE ids named in `text`, upper case, without duplicates, at most `MAX_CVES`.
pub fn find_cves(text: &str, into: &mut Vec<String>) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 13 <= bytes.len() && into.len() < MAX_CVES {
        if bytes[i..i + 4].eq_ignore_ascii_case(b"CVE-") && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let year = &bytes[i + 4..i + 8];
            let dash = bytes[i + 8] == b'-';
            let digits = bytes[i + 9..].iter().take_while(|b| b.is_ascii_digit()).count();
            if year.iter().all(u8::is_ascii_digit) && dash && (4..=7).contains(&digits) {
                let end = i + 9 + digits;
                if end == bytes.len() || !bytes[end].is_ascii_alphanumeric() {
                    let id = String::from_utf8_lossy(&bytes[i..end]).to_ascii_uppercase();
                    if !into.contains(&id) {
                        into.push(id);
                    }
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
}

fn cap(text: &str, max: usize) -> String {
    text.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// RFC 3339 / RFC 2822 / ISO date (or EUVD's "Nov 5, 2026, 9:59:47 PM") as UTC
/// `YYYY-MM-DDTHH:MM:SSZ`; a date more than a day in the future becomes now (an item cannot pin
/// itself to the top of the list).
pub fn normalize_date(raw: &str) -> String {
    use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
    let raw = raw.trim();
    let parsed: Option<DateTime<Utc>> = DateTime::parse_from_rfc3339(raw)
        .or_else(|_| DateTime::parse_from_rfc2822(raw))
        .map(|d| d.with_timezone(&Utc))
        .ok()
        .or_else(|| NaiveDateTime::parse_from_str(raw, "%b %d, %Y, %I:%M:%S %p").ok().map(|n| n.and_utc()))
        .or_else(|| NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S").ok().map(|n| n.and_utc()))
        .or_else(|| NaiveDate::parse_from_str(raw.get(..10).unwrap_or(raw), "%Y-%m-%d").ok().and_then(|d| d.and_hms_opt(0, 0, 0)).map(|n| n.and_utc()));
    let now = Utc::now();
    match parsed {
        Some(d) if d <= now + chrono::Duration::days(1) => d.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        Some(_) => now.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        None => String::new(),
    }
}

/// Severity from a CVSS base score.
pub fn severity_of_score(score: f64) -> Option<String> {
    let s = match score {
        s if s >= 9.0 => "critical",
        s if s >= 7.0 => "high",
        s if s >= 4.0 => "medium",
        s if s > 0.0 => "low",
        _ => return None,
    };
    Some(s.to_string())
}

fn finish(external_id: &str, title: &str, link: &str, date: &str, summary_html: &str, extra_cve_text: &str) -> Option<Parsed> {
    let title = plain_text(title, TITLE_CHARS);
    if title.is_empty() {
        return None;
    }
    let link = safe_link(link);
    let summary = plain_text(summary_html, SUMMARY_CHARS);
    let mut cves = Vec::new();
    find_cves(&title, &mut cves);
    find_cves(&plain_text(summary_html, FIELD_BYTES), &mut cves);
    find_cves(extra_cve_text, &mut cves);
    let id_source = [external_id.trim(), link.as_str(), title.as_str()].into_iter().find(|s| !s.is_empty()).unwrap_or_default();
    Some(Parsed {
        external_id: cap(id_source, EXTERNAL_ID_CHARS),
        title,
        link,
        published: normalize_date(date),
        severity: None,
        summary: (!summary.is_empty()).then_some(summary),
        cves,
        products: Vec::new(),
    })
}

// ---------- RSS / RDF / Atom ----------

#[derive(Default)]
struct Entry {
    id: String,
    title: String,
    link: String,
    date: String,
    summary: String,
    content: String,
}

fn local(name: &[u8]) -> String {
    String::from_utf8_lossy(name).to_ascii_lowercase()
}

fn push_capped(field: &mut String, text: &str) {
    if field.len() < FIELD_BYTES {
        let room = FIELD_BYTES - field.len();
        let mut end = text.len().min(room);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        field.push_str(&text[..end]);
    }
}

/// The `href` of an Atom `<link>` that points at the page (rel absent or "alternate").
fn atom_href(e: &BytesStart) -> Option<String> {
    let mut href = None;
    let mut rel_ok = true;
    // no duplicate-name check: it is quadratic in the attribute count (RUSTSEC-2026-0194)
    for attr in e.attributes().with_checks(false).flatten() {
        let value = attr.unescape_value().map(|v| v.into_owned()).unwrap_or_default();
        match local(attr.key.local_name().as_ref()).as_str() {
            "href" => href = Some(value),
            "rel" => rel_ok = value == "alternate",
            _ => {}
        }
    }
    href.filter(|_| rel_ok)
}

fn parse_xml(text: &str) -> Result<Vec<Parsed>, String> {
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);
    let mut stack: Vec<String> = Vec::new();
    let mut root: Option<String> = None;
    let mut entry: Option<(usize, Entry)> = None;
    let mut field: Option<(usize, String)> = None;
    let mut items = Vec::new();
    loop {
        let event = reader.read_event().map_err(|e| format!("bad XML at byte {}: {e}", reader.buffer_position()))?;
        match event {
            Event::DocType(_) => return Err("XML with a DTD refused".into()),
            Event::Start(ref e) | Event::Empty(ref e) => {
                let is_empty = matches!(event, Event::Empty(_));
                let name = local(e.local_name().as_ref());
                if root.is_none() {
                    if !matches!(name.as_str(), "rss" | "rdf" | "feed") {
                        return Err(format!("not a feed (root element <{}>)", cap(&name, 32)));
                    }
                    root = Some(name.clone());
                }
                let depth = stack.len();
                if !is_empty {
                    if depth >= MAX_DEPTH {
                        return Err("XML nested too deeply".into());
                    }
                    stack.push(name.clone());
                }
                if entry.is_none() && (name == "item" || name == "entry") && !is_empty {
                    if items.len() >= MAX_ITEMS {
                        break;
                    }
                    entry = Some((depth, Entry::default()));
                    continue;
                }
                if let Some((item_depth, current)) = entry.as_mut() {
                    if depth == *item_depth + 1 {
                        if name == "link" {
                            if let Some(href) = atom_href(e) {
                                if current.link.is_empty() {
                                    current.link = href;
                                }
                            }
                        }
                        if !is_empty && field.is_none() {
                            field = Some((depth, name));
                        }
                    }
                }
            }
            Event::Text(t) => {
                if let (Some((_, current)), Some((_, name))) = (entry.as_mut(), field.as_ref()) {
                    let raw = t.unescape().map(|c| c.into_owned()).unwrap_or_else(|_| String::from_utf8_lossy(&t.into_inner()).into_owned());
                    append_field(current, name, &raw);
                }
            }
            Event::CData(c) => {
                if let (Some((_, current)), Some((_, name))) = (entry.as_mut(), field.as_ref()) {
                    append_field(current, name, &String::from_utf8_lossy(&c.into_inner()));
                }
            }
            Event::End(_) => {
                let depth = stack.len().saturating_sub(1);
                stack.pop();
                if field.as_ref().is_some_and(|(d, _)| *d == depth) {
                    field = None;
                }
                if entry.as_ref().is_some_and(|(d, _)| *d == depth) {
                    if let Some((_, e)) = entry.take() {
                        let summary = if e.summary.trim().is_empty() { &e.content } else { &e.summary };
                        if let Some(p) = finish(&e.id, &e.title, &e.link, &e.date, summary, "") {
                            items.push(p);
                        }
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if root.is_none() {
        return Err("not a feed".into());
    }
    Ok(items)
}

fn append_field(e: &mut Entry, name: &str, text: &str) {
    let target = match name {
        "title" => &mut e.title,
        "link" => &mut e.link,
        "guid" | "id" => &mut e.id,
        "pubdate" | "published" | "date" => &mut e.date,
        "updated" if e.date.is_empty() => &mut e.date,
        "description" | "summary" => &mut e.summary,
        "content" | "encoded" => &mut e.content,
        _ => return,
    };
    if !target.is_empty() {
        push_capped(target, " ");
    }
    push_capped(target, text);
}

// ---------- JSON ----------

fn json_array(text: &str) -> Result<Vec<Value>, String> {
    match serde_json::from_str::<Value>(text).map_err(|_| "not JSON".to_string())? {
        Value::Array(a) => Ok(a),
        Value::Object(mut o) => match o.remove("items").or_else(|| o.remove("content")) {
            Some(Value::Array(a)) => Ok(a),
            _ => Err("unexpected JSON (no list of items)".into()),
        },
        _ => Err("unexpected JSON (no list of items)".into()),
    }
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// ENISA EUVD `lastvulnerabilities`: id, description, datePublished, baseScore, aliases
/// (newline-separated CVE/GHSA ids), vendors and products.
fn parse_euvd(text: &str) -> Result<Vec<Parsed>, String> {
    let mut items = Vec::new();
    for v in json_array(text)?.iter().take(MAX_ITEMS) {
        let id = s(v, "id");
        if !id.starts_with("EUVD-") || id.len() > 40 {
            continue;
        }
        let aliases = s(v, "aliases");
        let first_alias = aliases.lines().map(str::trim).find(|a| a.starts_with("CVE-")).unwrap_or_default();
        let title = if first_alias.is_empty() { id.to_string() } else { format!("{id} ({first_alias})") };
        let link = format!("https://euvd.enisa.europa.eu/vulnerability/{}", id.trim());
        let Some(mut p) = finish(id, &title, &link, s(v, "datePublished"), s(v, "description"), aliases) else { continue };
        p.severity = v.get("baseScore").and_then(Value::as_f64).and_then(severity_of_score);
        let mut products = Vec::new();
        let vendor = v.pointer("/enisaIdVendor/0/vendor/name").and_then(Value::as_str).unwrap_or_default();
        for prod in v.get("enisaIdProduct").and_then(Value::as_array).into_iter().flatten().take(MAX_PRODUCTS) {
            let name = prod.pointer("/product/name").and_then(Value::as_str).unwrap_or_default();
            push_product(&mut products, vendor, name);
        }
        if products.is_empty() && !vendor.is_empty() {
            push_product(&mut products, vendor, "");
        }
        p.products = products;
        items.push(p);
    }
    Ok(items)
}

/// GitHub Advisory Database REST: ghsa_id, cve_id, html_url, summary, severity, published_at,
/// vulnerabilities[].package {ecosystem, name}.
fn parse_github(text: &str) -> Result<Vec<Parsed>, String> {
    let mut items = Vec::new();
    for v in json_array(text)?.iter().take(MAX_ITEMS) {
        let id = s(v, "ghsa_id");
        if !id.starts_with("GHSA-") || id.len() > 40 {
            continue;
        }
        let summary = s(v, "summary");
        let title = if summary.is_empty() { id.to_string() } else { format!("{id}: {summary}") };
        let Some(mut p) = finish(id, &title, s(v, "html_url"), s(v, "published_at"), s(v, "description"), s(v, "cve_id")) else { continue };
        p.severity = match s(v, "severity") {
            sev @ ("critical" | "high" | "low") => Some(sev.to_string()),
            "medium" | "moderate" => Some("medium".into()),
            _ => None,
        };
        let mut products = Vec::new();
        for vuln in v.get("vulnerabilities").and_then(Value::as_array).into_iter().flatten().take(MAX_PRODUCTS) {
            push_product(&mut products, s(&vuln["package"], "ecosystem"), s(&vuln["package"], "name"));
        }
        p.products = products;
        items.push(p);
    }
    Ok(items)
}

/// Adds "vendor:product" (lower case, plain text, capped) once.
fn push_product(into: &mut Vec<String>, vendor: &str, product: &str) {
    let clean = |t: &str| plain_text(t, PRODUCT_CHARS / 2).to_lowercase().replace(['\n', ':'], " ");
    let (vendor, product) = (clean(vendor), clean(product));
    if vendor.is_empty() && product.is_empty() {
        return;
    }
    let entry = format!("{vendor}:{product}");
    if into.len() < MAX_PRODUCTS && !into.contains(&entry) {
        into.push(entry);
    }
}
