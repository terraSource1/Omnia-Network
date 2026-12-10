// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The crawler routes of src/routers/crawler.py: history (`/stats`, `/results`),
//! fingerprinting, subnet spidering (crawler_engine) and the CISA KEV harvest.
//! `/kb-docs/crawl` stays in Python: it indexes pages into the embedding service's
//! in-memory document list, which the Python copilot searches.

use crate::context::AppContext;
use crate::crawler_engine::{hosts, parse_network, resolve_target, Prober, Target, DEFAULT_WEB_PORTS, MAX_PORTS, USER_AGENT};
use crate::db_json::row_to_object;
use crate::network_audit::forbidden_target;
use crate::py_compat::{internal_server_error, py_repr, round};
use crate::py_json::dumps;
use crate::validation::{check_items, optional, parse_body, parse_params, required, text, unprocessable_errors, Field, Kind};
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

const JSON_COLUMNS: [&str; 4] = ["technologies", "ssl_info", "endpoints_found", "cve_matches"];

pub async fn stats(State(ctx): State<AppContext>) -> Response {
    let result = async {
        let count = |kind: &'static str| {
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM web_crawler_results WHERE scan_type = ?").bind(kind).fetch_one(&ctx.pool)
        };
        let (web, threat, kb) = (count("web_asset").await?, count("threat_intel").await?, count("knowledge_base").await?);
        let recent = sqlx::query(
            "SELECT id, scan_type, target, status_code, title, server_banner, created_at FROM web_crawler_results ORDER BY id DESC LIMIT 10",
        )
        .fetch_all(&ctx.pool)
        .await?;
        Ok::<_, sqlx::Error>((web, threat, kb, recent))
    }
    .await;
    // Python answers with zeros when the table cannot be read
    let (web, threat, kb, recent) = result.unwrap_or_default();
    let recent: Vec<Value> = recent.iter().map(|r| Value::Object(row_to_object(r))).collect();
    Json(json!({
        "total_web_assets_discovered": web,
        "threat_intel_harvests": threat,
        "knowledge_base_crawls": kb,
        "recent_scans": recent,
    }))
    .into_response()
}

pub async fn results(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let q = match parse_params(&params, &[optional("scan_type"), Field::int("limit").or("50")], "query") {
        Ok(q) => q,
        Err(response) => return response,
    };
    let scan_type = text(&q, "scan_type");
    let limit = q["limit"].as_i64().unwrap_or(50);
    let rows = if scan_type.is_empty() {
        sqlx::query("SELECT * FROM web_crawler_results ORDER BY id DESC LIMIT ?").bind(limit).fetch_all(&ctx.pool).await
    } else {
        sqlx::query("SELECT * FROM web_crawler_results WHERE scan_type = ? ORDER BY id DESC LIMIT ?")
            .bind(&scan_type)
            .bind(limit)
            .fetch_all(&ctx.pool)
            .await
    };
    let Ok(rows) = rows else {
        return internal_server_error();
    };
    let results: Vec<Value> = rows
        .iter()
        .map(|r| {
            let mut item = row_to_object(r);
            for column in JSON_COLUMNS {
                let parsed = item
                    .get(column)
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .and_then(|s| serde_json::from_str::<Value>(s).ok());
                if let Some(parsed) = parsed {
                    item.insert(column.into(), parsed);
                }
            }
            Value::Object(item)
        })
        .collect();
    Json(json!({ "status": "success", "total_count": results.len(), "results": results })).into_response()
}

pub async fn clear_results(State(ctx): State<AppContext>) -> Response {
    match sqlx::query("DELETE FROM web_crawler_results").execute(&ctx.pool).await {
        Ok(_) => Json(json!({ "status": "success", "message": "Cronologia risultati crawler azzerata con successo." })).into_response(),
        Err(_) => internal_server_error(),
    }
}

const FINGERPRINT_FIELDS: [Field; 2] = [required("target"), Field::list("ports").or("null").nullable()];
const SPIDER_FIELDS: [Field; 4] = [
    required("subnet"),
    Field::list("ports").or("null").nullable(),
    Field::int("max_hosts").or("254").nullable(),
    Field::int("auto_update_asset_db").kind(Kind::Bool).or("true").nullable(),
];
const HARVEST_FIELDS: [Field; 1] = [Field::int("max_cves").or("50").nullable()];

/// A request this port refuses where Python would go ahead; `code` is shown translated.
fn refusal(code: &str, message: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "detail": message, "code": code }))).into_response()
}

/// `req.ports` as `Optional[List[int]]`, then `ports or DEFAULT_WEB_PORTS`.
fn requested_ports(model: &Value) -> Result<Vec<i64>, Response> {
    let mut errors = Vec::new();
    let checked = check_items(&model["ports"], &Field::int("ports"), &[json!("body"), json!("ports")], &mut errors);
    if !errors.is_empty() {
        return Err(unprocessable_errors(errors));
    }
    // a number past i64 is just a port that cannot be open
    let ports: Vec<i64> = checked.as_array().map(|a| a.iter().map(|p| p.as_i64().unwrap_or(-1)).collect()).unwrap_or_default();
    if ports.len() > MAX_PORTS {
        return Err(refusal("crawler_too_many_ports", &format!("At most {MAX_PORTS} ports can be probed per request.")));
    }
    Ok(if ports.is_empty() { DEFAULT_WEB_PORTS.to_vec() } else { ports })
}

fn prober() -> Result<Prober, Response> {
    Prober::new().map_err(|_| internal_server_error())
}

pub async fn fingerprint(body: Bytes) -> Response {
    let req = match parse_body(&body, &FINGERPRINT_FIELDS) {
        Ok(req) => req,
        Err(response) => return response,
    };
    let ports = match requested_ports(&req) {
        Ok(ports) => ports,
        Err(response) => return response,
    };
    let mut target = text(&req, "target").trim().to_string();
    if target.contains("://") {
        target = target.split("://").nth(1).unwrap_or_default().split('/').next().unwrap_or_default().to_string();
    }
    let services = match resolve_target(&target).await {
        Target::Forbidden => return refusal("crawler_target_not_allowed", "Loopback and link-local addresses cannot be fingerprinted."),
        Target::Unresolved => Vec::new(),
        Target::Allowed(addrs) => match prober() {
            Ok(prober) => prober.scan_host(&target, &addrs, &ports).await,
            Err(response) => return response,
        },
    };
    Json(json!({ "status": "success", "target": target, "services_found_count": services.len(), "services": services })).into_response()
}

/// Stores the endpoints as `web_asset` results and, if asked, describes them on the
/// matching Asset_Hardware rows; the number of results stored.
async fn save_endpoints(ctx: &AppContext, endpoints: &[Value], update_assets: bool) -> usize {
    let mut saved = 0;
    for ep in endpoints {
        let ssl_info = if ep["ssl_info"].is_null() { json!({}) } else { ep["ssl_info"].clone() };
        let inserted = sqlx::query(
            "INSERT INTO web_crawler_results (scan_type, target, status_code, title, server_banner, technologies, ssl_info, endpoints_found, cve_matches, details) \
             VALUES ('web_asset', ?, ?, ?, ?, ?, ?, ?, '[]', ?);",
        )
        .bind(ep["url"].as_str())
        .bind(ep["status_code"].as_i64())
        .bind(ep["title"].as_str())
        .bind(ep["server_banner"].as_str())
        .bind(dumps(&ep["technologies"]))
        .bind(dumps(&ssl_info))
        .bind(dumps(&ep["sample_links"]))
        .bind(format!("Host {} Porta {}", ep["target_host"].as_str().unwrap_or_default(), ep["port"]))
        .execute(&ctx.pool)
        .await;
        if inserted.is_err() {
            continue; // Python logs a warning and goes on
        }
        saved += 1;
        if update_assets {
            let vendors: Vec<&str> = ep["technologies"].as_array().into_iter().flatten().filter_map(|t| t["vendor"].as_str()).collect();
            let short_title: String = ep["title"].as_str().unwrap_or_default().chars().take(30).collect();
            let mut description = format!("Web GUI ({short_title})");
            if !vendors.is_empty() {
                description.push_str(&format!(" - {}", vendors.join(", ")));
            }
            let _ = sqlx::query("UPDATE Asset_Hardware SET Porta_Servizio_Stato = ?, Dettaglio_Servizio = ? WHERE IP_Address = ?;")
                .bind(format!("Web Port {} (Online)", ep["port"]))
                .bind(description)
                .bind(ep["target_host"].as_str())
                .execute(&ctx.pool)
                .await;
        }
    }
    saved
}

pub async fn spider_subnet(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let req = match parse_body(&body, &SPIDER_FIELDS) {
        Ok(req) => req,
        Err(response) => return response,
    };
    let ports = match requested_ports(&req) {
        Ok(ports) => ports,
        Err(response) => return response,
    };
    let subnet = text(&req, "subnet").trim().to_string();
    // `max_hosts or 254`
    let max_hosts = req["max_hosts"].as_i64().or_else(|| req["max_hosts"].as_u64().map(|_| i64::MAX)).filter(|n| *n != 0).unwrap_or(254);
    let update_assets = req["auto_update_asset_db"].as_bool().unwrap_or(true);
    let Some((network, prefix)) = parse_network(&subnet) else {
        let message = format!("Formato subnet non valido: {} does not appear to be an IPv4 or IPv6 network", py_repr(&json!(subnet)));
        return Json(json!({ "status": "error", "message": message, "endpoints": [] })).into_response();
    };
    let listed = hosts(network, prefix, max_hosts);
    let allowed: Vec<IpAddr> = listed.iter().copied().filter(|ip| !forbidden_target(ip)).collect();
    if allowed.is_empty() && !listed.is_empty() {
        return refusal("crawler_subnet_not_allowed", "Loopback and link-local subnets cannot be spidered.");
    }
    // a sensitive (medical or industrial) network is never crawled (sessions 19b, 19e)
    let sensitive = crate::sensitive_networks::load(&ctx.pool).await;
    let allowed: Vec<IpAddr> = allowed.into_iter().filter(|ip| !sensitive.contains(&ip.to_string())).collect();
    if allowed.is_empty() && !listed.is_empty() {
        return refusal("crawler_subnet_sensitive", "Sensitive networks are never crawled.");
    }
    let prober = match prober() {
        Ok(prober) => prober,
        Err(response) => return response,
    };
    let started = Instant::now();
    let endpoints = prober.spider(&allowed, &ports).await;
    let saved = save_endpoints(&ctx, &endpoints, update_assets).await;
    Json(json!({
        "status": "success",
        "subnet": subnet,
        "hosts_scanned": allowed.len(),
        "endpoints_found_count": endpoints.len(),
        "endpoints": endpoints,
        "duration_seconds": round(started.elapsed().as_secs_f64(), 2),
        "results_saved_to_db": saved,
    }))
    .into_response()
}

const CISA_KEV_URL: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const FEED_TIMEOUT: Duration = Duration::from_secs(8);
/// The KEV catalogue is a few MB; Python reads any size.
const MAX_FEED_BYTES: usize = 64 * 1024 * 1024;

/// The curated advisories Python falls back on when the feed cannot be fetched or read.
fn fallback_cves() -> Vec<Value> {
    vec![
        json!({
            "id": "CVE-2024-21887", "vendor": "Ivanti", "product": "Connect Secure / Policy Secure",
            "title": "Ivanti Web GUI Command Injection",
            "description": "Iniezione comandi non autenticata su endpoint web management.",
            "remediation": "Applicare mitigazione urgente Ivanti ed isolare porta web da WAN.",
            "severity": "CRITICAL", "cvss": 9.8
        }),
        json!({
            "id": "CVE-2024-3400", "vendor": "Palo Alto Networks", "product": "PAN-OS GlobalProtect",
            "title": "PAN-OS Arbitrary File Creation",
            "description": "Esecuzione di codice arbitrario da remoto senza autenticazione.",
            "remediation": "Disabilitare telemetria del dispositivo o applicare hotfix PAN-OS.",
            "severity": "CRITICAL", "cvss": 10.0
        }),
        json!({
            "id": "CVE-2024-27198", "vendor": "JetBrains / Web Server", "product": "TeamCity Web Management",
            "title": "TeamCity Authentication Bypass",
            "description": "Bypass autenticazione per acquisizione controllo amministrativo.",
            "remediation": "Aggiornare immediatamente alla versione 2023.11.4+.",
            "severity": "CRITICAL", "cvss": 9.8
        }),
    ]
}

/// The range of `seq[:n]` for a sequence of `len` items.
fn py_head(len: usize, n: i64) -> usize {
    if n >= 0 { len.min(n as usize) } else { len.saturating_sub(n.unsigned_abs() as usize) }
}

/// The advisories of a KEV document; `None` where Python raises and falls back.
fn parse_kev(feed: &Value, max_cves: i64) -> Option<Vec<Value>> {
    let vulnerabilities = feed.as_object()?.get("vulnerabilities").cloned().unwrap_or_else(|| json!([]));
    let items = match vulnerabilities {
        Value::Array(items) => {
            let keep = py_head(items.len(), max_cves);
            items.into_iter().take(keep).collect::<Vec<_>>()
        }
        // a string slices fine, and only an empty slice gets through the loop
        Value::String(s) if py_head(s.chars().count(), max_cves) == 0 => Vec::new(),
        _ => return None,
    };
    let mut cves = Vec::new();
    for item in items {
        let v = item.as_object()?;
        let get = |key: &str, default: Value| v.get(key).cloned().unwrap_or(default);
        cves.push(json!({
            "id": get("cveID", Value::Null),
            "vendor": get("vendorProject", json!("Unknown")),
            "product": get("product", json!("")),
            "title": get("vulnerabilityName", json!("")),
            "description": get("shortDescription", json!("")),
            "remediation": get("requiredAction", json!("Aggiornare alla patch del vendor.")),
            "severity": "CRITICAL",
            "cvss": 9.0,
            "date_added": get("dateAdded", json!("")),
        }));
    }
    Some(cves)
}

/// The KEV document: `Ok(None)` for an answer other than 200 (Python then harvests
/// nothing), `Err` where httpx raises.
async fn fetch_kev() -> Result<Option<Vec<u8>>, String> {
    let client = crate::http_client::internet().timeout(FEED_TIMEOUT).user_agent(USER_AGENT).build().map_err(|e| e.to_string())?;
    let mut response = client.get(CISA_KEV_URL).send().await.map_err(|e| e.to_string())?;
    if response.status() != reqwest::StatusCode::OK {
        return Ok(None);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_FEED_BYTES {
            return Err("feed too large".into());
        }
    }
    Ok(Some(body))
}

/// Python's `==` between two rule ids.
fn same_id(a: &Value, b: &Value) -> bool {
    let number = |v: &Value| match v {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        _ => None,
    };
    match (number(a), number(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

/// `CVEVulnerabilityAuditorAgent.add_cve_rule`: whether the rule was new and stored;
/// `Err` where Python raises (a stored rule that is not JSON, an id SQLite cannot bind).
async fn add_cve_rule(ctx: &AppContext, rule: &Value) -> Result<bool, ()> {
    let stored = sqlx::query_scalar::<_, String>("SELECT rule_json FROM ai_cve_rules ORDER BY id;").fetch_all(&ctx.pool).await.unwrap_or_default();
    let mut known = crate::ai_agents_routes::builtin_cve_rules();
    for text in stored {
        known.push(serde_json::from_str(&text).map_err(|_| ())?);
    }
    for existing in &known {
        if same_id(existing.get("id").ok_or(())?, &rule["id"]) {
            return Ok(false);
        }
    }
    let query = sqlx::query("INSERT OR IGNORE INTO ai_cve_rules (rule_id, rule_json) VALUES (?, ?);");
    let query = match &rule["id"] {
        Value::String(s) => query.bind(s.clone()),
        Value::Number(n) if n.is_f64() => query.bind(n.as_f64()),
        Value::Number(n) => query.bind(n.as_i64()),
        Value::Bool(b) => query.bind(i64::from(*b)),
        // NOT NULL makes OR IGNORE skip it
        Value::Null => query.bind(None::<String>),
        _ => return Err(()),
    };
    let result = query.bind(dumps(rule)).execute(&ctx.pool).await.map_err(|_| ())?;
    Ok(result.rows_affected() == 1)
}

pub async fn harvest_threat_feeds(State(ctx): State<AppContext>, body: Bytes) -> Response {
    // the body may be left out (`req: ThreatHarvestRequest = ThreatHarvestRequest()`)
    let req = if body.trim_ascii().is_empty() || body.trim_ascii() == b"null" {
        json!({ "max_cves": 50 })
    } else {
        match parse_body(&body, &HARVEST_FIELDS) {
            Ok(req) => req,
            Err(response) => return response,
        }
    };
    let max_cves = req["max_cves"].as_i64().or_else(|| req["max_cves"].as_u64().map(|_| i64::MAX)).filter(|n| *n != 0).unwrap_or(50);
    let cves = match fetch_kev().await {
        Ok(Some(body)) => serde_json::from_slice::<Value>(&body).ok().and_then(|feed| parse_kev(&feed, max_cves)).unwrap_or_else(fallback_cves),
        Ok(None) => Vec::new(),
        Err(_) => fallback_cves(),
    };

    let mut injected = 0;
    for cve in &cves {
        let rule = json!({
            "id": cve["id"],
            "vendor": cve["vendor"],
            "target_type": [cve["vendor"], cve["product"], "Hardware", "Gateway", "Web Server"],
            "severity": cve["severity"],
            "cvss": cve["cvss"],
            "title": cve["title"],
            "description": cve["description"],
            "remediation": cve["remediation"],
        });
        match add_cve_rule(&ctx, &rule).await {
            Ok(true) => injected += 1,
            Ok(false) => {}
            Err(()) => return internal_server_error(),
        }
    }
    let vendors: Vec<&Value> = cves.iter().map(|c| &c["vendor"]).collect();
    let ids: Vec<&Value> = cves.iter().map(|c| &c["id"]).collect();
    // Python only logs a warning if this row cannot be written
    let _ = sqlx::query(
        "INSERT INTO web_crawler_results (scan_type, target, status_code, title, server_banner, technologies, ssl_info, endpoints_found, cve_matches, details) \
         VALUES ('threat_intel', ?, 200, ?, 'Threat Intelligence Engine', ?, '{}', '[]', ?, ?);",
    )
    .bind(CISA_KEV_URL)
    .bind(format!("CISA KEV Live Harvest ({} CVEs)", cves.len()))
    .bind(dumps(&vendors))
    .bind(dumps(&ids))
    .bind(format!("Iniettate {injected} nuove regole CVE nel Firmware Auditor"))
    .execute(&ctx.pool)
    .await;
    Json(json!({ "status": "success", "total_cves_harvested": cves.len(), "new_rules_injected": injected, "cves": cves })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kev_documents_read_like_python() {
        let feed = json!({ "vulnerabilities": [
            { "cveID": "CVE-1", "vendorProject": "Acme", "product": "Box", "vulnerabilityName": "T", "shortDescription": "D", "requiredAction": "R", "dateAdded": "2024-01-02" },
            { "cveID": "CVE-2", "vendorProject": null },
            { "cveID": "CVE-3" },
        ]});
        let cves = parse_kev(&feed, 2).unwrap();
        assert_eq!(cves.len(), 2);
        assert_eq!(cves[0]["remediation"], "R");
        assert_eq!((cves[1]["vendor"].clone(), cves[1]["remediation"].clone()), (Value::Null, json!("Aggiornare alla patch del vendor.")));
        assert_eq!(parse_kev(&feed, -1).unwrap().len(), 2);
        assert_eq!(parse_kev(&json!({}), 50).unwrap().len(), 0);
        assert_eq!(parse_kev(&json!({ "vulnerabilities": "" }), 50).unwrap().len(), 0);
        for broken in [json!([]), json!({ "vulnerabilities": "x" }), json!({ "vulnerabilities": {} }), json!({ "vulnerabilities": [1] })] {
            assert!(parse_kev(&broken, 50).is_none(), "{broken}");
        }
    }

    #[test]
    fn rule_ids_compare_like_python() {
        assert!(same_id(&json!(1), &json!(1.0)));
        assert!(same_id(&json!(true), &json!(1)));
        assert!(!same_id(&json!("1"), &json!(1)));
        assert!(same_id(&json!("CVE-1"), &json!("CVE-1")));
    }
}
