// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Validation of the incident bodies the routes accept. Times are Unix seconds or RFC 3339 text.

use super::store::{Incident, IncidentFields};
use serde_json::{Map, Value};

pub const TITLE_MAX: usize = 200;
pub const DESCRIPTION_MAX: usize = 10_000;
pub const REFERENCE_MAX: usize = 120;
pub const THREATS_MAX: usize = 100;
pub const SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];
/// Times before 2020 or more than a day ahead are refused (a typo, not an incident).
const EARLIEST: f64 = 1_577_836_800.0;
const FUTURE_SLACK: f64 = 86_400.0;

/// A time field: a number of Unix seconds or an RFC 3339 text; `null` or absent is None.
pub fn time(value: Option<&Value>, now: f64) -> Result<Option<f64>, &'static str> {
    let at = match value {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Number(n)) => n.as_f64().ok_or("bad_time")?,
        Some(Value::String(s)) => chrono::DateTime::parse_from_rfc3339(s.trim()).map_err(|_| "bad_time")?.timestamp() as f64,
        Some(_) => return Err("bad_time"),
    };
    if !at.is_finite() || at < EARLIEST || at > now + FUTURE_SLACK {
        return Err("bad_time");
    }
    Ok(Some(at))
}

/// A single-line text of at most `max` characters, trimmed.
pub fn line(value: Option<&Value>, max: usize, code: &'static str) -> Result<String, &'static str> {
    let text = match value {
        None | Some(Value::Null) => "",
        Some(Value::String(s)) => s.trim(),
        Some(_) => return Err(code),
    };
    if text.chars().count() > max || text.chars().any(char::is_control) {
        return Err(code);
    }
    Ok(text.to_string())
}

fn multiline(value: Option<&Value>, max: usize, code: &'static str) -> Result<String, &'static str> {
    let text = match value {
        None | Some(Value::Null) => "",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Err(code),
    };
    if text.chars().count() > max || text.chars().any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t') {
        return Err(code);
    }
    Ok(text.replace("\r\n", "\n").trim().to_string())
}

fn threat_ids(value: Option<&Value>) -> Result<Vec<i64>, &'static str> {
    let items = match value {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(items)) if items.len() <= THREATS_MAX => items,
        Some(_) => return Err("bad_threats"),
    };
    let mut ids: Vec<i64> = items.iter().map(|v| v.as_i64().filter(|id| *id > 0).ok_or("bad_threats")).collect::<Result<_, _>>()?;
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

/// The fields of a create (`base` None) or of an update (`base` the stored incident: a field the
/// body leaves out keeps its value). `known_country` says whether a profile exists for a code.
pub fn fields(body: &Map<String, Value>, base: Option<&Incident>, now: f64, known_country: impl Fn(&str) -> bool) -> Result<IncidentFields, &'static str> {
    let has = |key: &str| body.contains_key(key) || base.is_none();
    let title = if has("title") { line(body.get("title"), TITLE_MAX, "bad_title")? } else { base.map(|b| b.title.clone()).unwrap_or_default() };
    if title.is_empty() {
        return Err("bad_title");
    }
    let description = if has("description") {
        multiline(body.get("description"), DESCRIPTION_MAX, "bad_description")?
    } else {
        base.map(|b| b.description.clone()).unwrap_or_default()
    };
    let country = if has("country") { line(body.get("country"), 2, "bad_country")?.to_uppercase() } else { base.map(|b| b.country.clone()).unwrap_or_default() };
    if !known_country(&country) {
        return Err("bad_country");
    }
    let severity = match (body.get("severity"), base) {
        (Some(v), _) => v.as_str().filter(|s| SEVERITIES.contains(s)).ok_or("bad_severity")?.to_string(),
        (None, Some(b)) => b.severity.clone(),
        (None, None) => "medium".to_string(),
    };
    let confirmed_at = if has("confirmed_at") { time(body.get("confirmed_at"), now)? } else { base.and_then(|b| b.confirmed_at) };
    // a new incident without a detection time was detected when it was confirmed, or now
    let detected_at = if has("detected_at") { time(body.get("detected_at"), now)?.unwrap_or(confirmed_at.unwrap_or(now)) } else { base.map_or(now, |b| b.detected_at) };
    if confirmed_at.is_some_and(|c| c < detected_at) {
        return Err("confirmed_before_detected");
    }
    let threat_ids = if has("threat_ids") { threat_ids(body.get("threat_ids"))? } else { base.map(Incident::threat_ids).unwrap_or_default() };
    Ok(IncidentFields { title, description, country, severity, detected_at, confirmed_at, threat_ids })
}

/// The body of "mark as sent": `{sent_at?, reference?}` (sent_at defaults to now), or
/// `{sent: false}` to clear a stage marked by mistake.
pub fn sent(body: &Map<String, Value>, now: f64) -> Result<(Option<f64>, String), &'static str> {
    if body.get("sent") == Some(&Value::Bool(false)) {
        return Ok((None, String::new()));
    }
    let at = time(body.get("sent_at"), now)?.unwrap_or(now);
    let reference = line(body.get("reference"), REFERENCE_MAX, "bad_reference")?;
    Ok((Some(at), reference))
}
