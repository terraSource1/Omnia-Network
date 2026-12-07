// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part C: Hetzner Cloud (servers, primary/floating IPs, firewalls, volumes), read with a read-only
//! API token (`Authorization: Bearer`). Only `GET https://api.hetzner.cloud/v1/...` calls exist.
//!
//! Lists are read one page at a time (`meta.pagination.next_page`) and normalised item by item, so a
//! raw page is dropped before the next one is read. Hetzner does not report whether a volume is
//! encrypted: `disk.encrypted` is `null` (not readable), never `false`.

use crate::cloud::http::Client;
use crate::cloud::model::{clean, Caps, Collection, CollectError, Credentials, Resource};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::Duration;

const API: &str = "https://api.hetzner.cloud/v1";
/// The largest page Hetzner serves.
const PER_PAGE: usize = 50;
/// Pages read per list at most (50 × 200 = 10,000 items, above every cap).
const MAX_PAGES: u64 = 200;
/// The longest wait a rate limit may ask for before the call gives up with `rate_limited`.
const MAX_RATE_WAIT_SECS: u64 = 30;
const TOKEN_MAX_CHARS: usize = 256;

/// The lists read, in order (their names are also the `not_checked` api names).
pub const APIS: [&str; 5] = ["firewalls", "floating_ips", "servers", "primary_ips", "volumes"];

/// The token from the credentials: letters, digits, `-` and `_` only (it goes into a header).
pub fn token(creds: &Credentials) -> Result<&str, CollectError> {
    let token = creds.get("token").and_then(Value::as_str).ok_or(CollectError::InvalidInput)?;
    let valid = !token.is_empty() && token.len() <= TOKEN_MAX_CHARS && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if valid {
        Ok(token)
    } else {
        Err(CollectError::InvalidInput)
    }
}

fn error_of(status: u16) -> CollectError {
    match status {
        401 => CollectError::AuthFailed,
        403 => CollectError::PermissionDenied,
        429 => CollectError::RateLimited,
        500..=599 => CollectError::Network,
        _ => CollectError::BadAnswer,
    }
}

/// Seconds to wait as a 429 answer asks (`RateLimit-Reset`, a Unix time), `None` past the limit.
fn rate_wait(reset: Option<&str>) -> Option<u64> {
    let now = chrono::Utc::now().timestamp();
    let wait = reset.and_then(|r| r.trim().parse::<i64>().ok()).map_or(1, |at| (at - now).max(0)) as u64;
    (wait <= MAX_RATE_WAIT_SECS).then_some(wait)
}

/// One GET, retried once after a rate limit that asks for at most `MAX_RATE_WAIT_SECS`.
async fn get_json(client: &Client, token: &str, path: &str) -> Result<Value, CollectError> {
    let headers = [("authorization", format!("Bearer {token}")), ("accept", "application/json".to_string())];
    let url = format!("{API}{path}");
    let mut answer = client.get(&url, &headers).await?;
    if answer.status == 429 {
        let wait = rate_wait(answer.header("ratelimit-reset")).ok_or(CollectError::RateLimited)?;
        tokio::time::sleep(Duration::from_secs(wait)).await;
        answer = client.get(&url, &headers).await?;
    }
    if answer.status != 200 {
        return Err(error_of(answer.status));
    }
    serde_json::from_slice(&answer.body).map_err(|_| CollectError::BadAnswer)
}

/// Reads every page of `/v1/<list>`, handing each item to `each` while `room` lasts. Returns false
/// when the list was cut (at `room` or at `MAX_PAGES`).
async fn read_list(client: &Client, token: &str, list: &str, room: usize, mut each: impl FnMut(&Value)) -> Result<bool, CollectError> {
    let mut page = 1u64;
    let mut taken = 0usize;
    loop {
        let answer = get_json(client, token, &format!("/{list}?page={page}&per_page={PER_PAGE}")).await?;
        let items = answer.get(list).and_then(Value::as_array).ok_or(CollectError::BadAnswer)?;
        for item in items {
            if taken >= room {
                return Ok(false);
            }
            each(item);
            taken += 1;
        }
        match answer.pointer("/meta/pagination/next_page").and_then(Value::as_u64) {
            Some(next) if next > page && next <= MAX_PAGES => page = next,
            Some(next) if next > page => return Ok(false),
            _ => return Ok(true),
        }
    }
}

fn text(v: &Value) -> String {
    v.as_str().map(clean).unwrap_or_default()
}

fn id_text(v: &Value) -> Option<String> {
    v.as_i64().map(|id| id.to_string())
}

fn location(v: &Value) -> String {
    for pointer in ["/datacenter/location/name", "/location/name", "/home_location/name"] {
        if let Some(name) = v.pointer(pointer).and_then(Value::as_str) {
            return clean(name);
        }
    }
    String::new()
}

/// "22" → (22, 22), "80-85" → (80, 85), "any" → (1, 65535); anything else is not readable (null).
fn ports(raw: &Value) -> (Value, Value) {
    let Some(text) = raw.as_str().map(str::trim) else { return (Value::Null, Value::Null) };
    if text.eq_ignore_ascii_case("any") {
        return (json!(1), json!(65535));
    }
    let (from, to) = text.split_once('-').unwrap_or((text, text));
    match (from.trim().parse::<u16>(), to.trim().parse::<u16>()) {
        (Ok(from), Ok(to)) if from >= 1 && from <= to => (json!(from), json!(to)),
        _ => (Value::Null, Value::Null),
    }
}

fn texts(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(Value::as_str).map(clean).filter(|s| !s.is_empty()).collect()).unwrap_or_default()
}

/// One firewall rule in the model; `None` for ESP and GRE (no ports to open).
fn firewall_rule(rule: &Value) -> Option<Value> {
    let direction = rule["direction"].as_str().filter(|d| *d == "in" || *d == "out")?;
    let protocol = rule["protocol"].as_str().filter(|p| ["tcp", "udp", "icmp"].contains(p))?;
    let (port_from, port_to) = if protocol == "icmp" { (Value::Null, Value::Null) } else { ports(&rule["port"]) };
    let sources = if direction == "in" { texts(&rule["source_ips"]) } else { texts(&rule["destination_ips"]) };
    Some(json!({ "direction": direction, "protocol": protocol, "port_from": port_from, "port_to": port_to, "sources": sources }))
}

/// The servers a firewall applies to, directly or through a label selector.
fn applied_servers(fw: &Value) -> Vec<i64> {
    let mut out = Vec::new();
    for target in fw["applied_to"].as_array().into_iter().flatten() {
        if let Some(id) = target.pointer("/server/id").and_then(Value::as_i64) {
            out.push(id);
        }
        for resource in target["applied_to_resources"].as_array().into_iter().flatten() {
            if let Some(id) = resource.pointer("/server/id").and_then(Value::as_i64) {
                out.push(id);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// A firewall and the servers it applies to.
pub fn firewall(fw: &Value) -> Option<(Resource, Vec<i64>)> {
    let id = id_text(&fw["id"])?;
    let servers = applied_servers(fw);
    let rules: Vec<Value> = fw["rules"].as_array().into_iter().flatten().filter_map(firewall_rule).collect();
    let attached: Vec<String> = servers.iter().map(i64::to_string).collect();
    let data = json!({ "rules": rules, "attached_to": attached });
    Some((Resource { kind: "firewall".into(), provider_id: id, region: String::new(), name: text(&fw["name"]), data }, servers))
}

/// A server; `firewalls` and `floating` come from the firewall and floating IP lists.
pub fn server(s: &Value, firewalls: &HashMap<i64, Vec<i64>>, floating: &HashMap<i64, Vec<String>>) -> Option<Resource> {
    let raw_id = s["id"].as_i64()?;
    let mut public_ips: Vec<String> = Vec::new();
    for pointer in ["/public_net/ipv4/ip", "/public_net/ipv6/ip"] {
        if let Some(ip) = s.pointer(pointer).and_then(Value::as_str) {
            public_ips.push(clean(ip));
        }
    }
    public_ips.extend(floating.get(&raw_id).cloned().unwrap_or_default());
    let mut private_ips = Vec::new();
    for net in s["private_net"].as_array().into_iter().flatten() {
        private_ips.extend(net["ip"].as_str().map(clean));
        private_ips.extend(texts(&net["alias_ips"]));
    }
    let mut firewall_ids: Vec<i64> = s.pointer("/public_net/firewalls").and_then(Value::as_array).into_iter().flatten().filter_map(|f| f["id"].as_i64()).collect();
    firewall_ids.extend(firewalls.get(&raw_id).cloned().unwrap_or_default());
    firewall_ids.sort_unstable();
    firewall_ids.dedup();
    let image = &s["image"];
    let os = match (image["os_flavor"].as_str(), image["os_version"].as_str()) {
        (Some(flavor), Some(version)) => json!(clean(&format!("{flavor} {version}"))),
        (Some(flavor), None) => json!(clean(flavor)),
        _ => Value::Null,
    };
    let image_name = image["name"].as_str().or_else(|| image["description"].as_str()).map_or(Value::Null, |n| json!(clean(n)));
    let name = text(&s["name"]);
    let data = json!({
        "state": text(&s["status"]),
        "instance_type": s.pointer("/server_type/name").map(text).unwrap_or_default(),
        "image": image_name,
        "os": os,
        "public_ips": public_ips,
        "private_ips": private_ips,
        "hostname": name,
        "firewall_ids": firewall_ids.iter().map(i64::to_string).collect::<Vec<_>>(),
    });
    Some(Resource { kind: "vm".into(), provider_id: raw_id.to_string(), region: location(s), name, data })
}

/// A primary IP (`attached_to`: the server id, or null when unassigned).
pub fn primary_ip(p: &Value) -> Option<Resource> {
    let id = id_text(&p["id"])?;
    let attached = if p["assignee_type"].as_str() == Some("server") { id_text(&p["assignee_id"]) } else { None };
    let data = json!({ "ip": text(&p["ip"]), "attached_to": attached });
    Some(Resource { kind: "public_ip".into(), provider_id: format!("primary:{id}"), region: location(p), name: text(&p["name"]), data })
}

/// A floating IP (`attached_to`: the server id, or null when unassigned).
pub fn floating_ip(f: &Value) -> Option<Resource> {
    let id = id_text(&f["id"])?;
    let data = json!({ "ip": text(&f["ip"]), "attached_to": id_text(&f["server"]) });
    Some(Resource { kind: "public_ip".into(), provider_id: format!("floating:{id}"), region: location(f), name: text(&f["name"]), data })
}

/// A volume. Hetzner does not report encryption: `encrypted` is null.
pub fn volume(v: &Value) -> Option<Resource> {
    let id = id_text(&v["id"])?;
    let data = json!({ "encrypted": Value::Null, "attached_to": id_text(&v["server"]), "size_gb": v["size"].as_i64() });
    Some(Resource { kind: "disk".into(), provider_id: id, region: location(v), name: text(&v["name"]), data })
}

/// One cheap identity call: `GET /v1/servers?per_page=1`.
pub async fn test(client: &Client, creds: &Credentials, _config: &Value) -> Result<(), CollectError> {
    let token = token(creds)?;
    let answer = get_json(client, token, "/servers?per_page=1").await?;
    answer.get("servers").and_then(Value::as_array).map(|_| ()).ok_or(CollectError::BadAnswer)
}

/// Everything readable, normalised (`cloud::model`); a list that cannot be read goes to `not_checked`.
/// A list cut at `caps.max_resources` is not reported here: the sync sees the cap was reached.
pub async fn collect(client: &Client, creds: &Credentials, _config: &Value, caps: &Caps) -> Collection {
    let mut out = Collection::default();
    let token = match token(creds) {
        Ok(token) => token,
        Err(e) => {
            out.not_checked = APIS.iter().map(|api| (api.to_string(), e)).collect();
            return out;
        }
    };
    let mut fw_by_server: HashMap<i64, Vec<i64>> = HashMap::new();
    let mut floating_by_server: HashMap<i64, Vec<String>> = HashMap::new();
    // an answer that rules out every further call (bad token, host refused) ends the read
    let mut fatal: Option<CollectError> = None;
    for api in APIS {
        if let Some(e) = fatal {
            out.not_checked.push((api.to_string(), e));
            continue;
        }
        let room = caps.max_resources.saturating_sub(out.resources.len());
        let mut found: Vec<Resource> = Vec::new();
        let read = read_list(client, token, api, room, |item| match api {
            "firewalls" => {
                if let Some((resource, servers)) = firewall(item) {
                    let fw_id = item["id"].as_i64().unwrap_or_default();
                    for s in servers {
                        fw_by_server.entry(s).or_default().push(fw_id);
                    }
                    found.push(resource);
                }
            }
            "floating_ips" => {
                if let Some(resource) = floating_ip(item) {
                    if let Some(server) = item["server"].as_i64() {
                        floating_by_server.entry(server).or_default().push(text(&item["ip"]));
                    }
                    found.push(resource);
                }
            }
            "servers" => found.extend(server(item, &fw_by_server, &floating_by_server)),
            "primary_ips" => found.extend(primary_ip(item)),
            _ => found.extend(volume(item)),
        })
        .await;
        out.resources.append(&mut found);
        if let Err(e) = read {
            if matches!(e, CollectError::AuthFailed | CollectError::NotAllowedHost | CollectError::InvalidInput) {
                fatal = Some(e);
            }
            out.not_checked.push((api.to_string(), e));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Value {
        let path = format!("{}/tests/fixtures/cloud/hetzner/{name}", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn firewalls_keep_rules_and_every_applied_server() {
        let list = fixture("firewalls.json");
        let (web, servers) = firewall(&list["firewalls"][0]).unwrap();
        assert_eq!(servers, vec![42, 43], "direct and through a label selector");
        assert_eq!(web.data["attached_to"], json!(["42", "43"]));
        let rules = web.data["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 4, "GRE carries no ports and is left out");
        assert_eq!(rules[0], json!({ "direction": "in", "protocol": "tcp", "port_from": 22, "port_to": 22, "sources": ["0.0.0.0/0", "::/0"] }));
        assert_eq!(rules[1]["port_from"], 80);
        assert_eq!(rules[1]["port_to"], 443);
        assert_eq!(rules[2]["port_from"], Value::Null, "ICMP has no ports");
        assert_eq!(rules[3], json!({ "direction": "out", "protocol": "udp", "port_from": 1, "port_to": 65535, "sources": ["0.0.0.0/0"] }));
        let (spare, servers) = firewall(&list["firewalls"][1]).unwrap();
        assert!(servers.is_empty());
        assert_eq!(spare.data["attached_to"], json!([]));
    }

    #[test]
    fn servers_are_normalised_with_their_firewalls_and_addresses() {
        let fw = HashMap::from([(42, vec![38]), (43, vec![38])]);
        let floating = HashMap::from([(42, vec!["198.51.100.7".to_string()])]);
        let s = server(&fixture("servers_page1.json")["servers"][0], &fw, &floating).unwrap();
        assert_eq!((s.kind.as_str(), s.provider_id.as_str(), s.region.as_str(), s.name.as_str()), ("vm", "42", "fsn1", "web-01"));
        assert_eq!(s.data["public_ips"], json!(["203.0.113.10", "2001:db8:1234::/64", "198.51.100.7"]));
        assert_eq!(s.data["private_ips"], json!(["10.0.0.2", "10.0.0.3"]));
        assert_eq!(s.data["firewall_ids"], json!(["38"]));
        assert_eq!(s.data["os"], "ubuntu 24.04");
        assert_eq!(s.data["instance_type"], "cx22");
        assert_eq!(s.data["state"], "running");
        let db = server(&fixture("servers_page2.json")["servers"][0], &fw, &floating).unwrap();
        assert_eq!(db.name, "db -01", "bidi override stripped");
        assert_eq!(db.data["image"], Value::Null);
        assert_eq!(db.data["os"], Value::Null);
        assert_eq!(db.data["firewall_ids"], json!(["38"]), "applied through the label selector");
        let none = server(&fixture("servers_page2.json")["servers"][0], &HashMap::new(), &HashMap::new()).unwrap();
        assert_eq!(none.data["firewall_ids"], json!([]));
    }

    #[test]
    fn addresses_and_volumes() {
        let primary = fixture("primary_ips.json");
        let a = primary_ip(&primary["primary_ips"][0]).unwrap();
        assert_eq!((a.provider_id.as_str(), &a.data), ("primary:501", &json!({ "ip": "203.0.113.10", "attached_to": "42" })));
        assert_eq!(primary_ip(&primary["primary_ips"][1]).unwrap().data["attached_to"], Value::Null);
        let f = floating_ip(&fixture("floating_ips.json")["floating_ips"][0]).unwrap();
        assert_eq!((f.provider_id.as_str(), f.region.as_str()), ("floating:701", "fsn1"));
        let volumes = fixture("volumes.json");
        let v = volume(&volumes["volumes"][0]).unwrap();
        assert_eq!(v.data, json!({ "encrypted": null, "attached_to": "42", "size_gb": 100 }), "encryption is not reported: null, never false");
        assert_eq!(volume(&volumes["volumes"][1]).unwrap().data["attached_to"], Value::Null);
    }

    #[test]
    fn port_ranges() {
        assert_eq!(ports(&json!("22")), (json!(22), json!(22)));
        assert_eq!(ports(&json!("1000-2000")), (json!(1000), json!(2000)));
        assert_eq!(ports(&json!("any")), (json!(1), json!(65535)));
        assert_eq!(ports(&json!("9-3")), (Value::Null, Value::Null));
        assert_eq!(ports(&Value::Null), (Value::Null, Value::Null));
    }

    #[test]
    fn tokens_are_checked_before_any_call() {
        let creds = |t: &str| serde_json::from_value::<Credentials>(json!({ "token": t })).unwrap();
        assert!(token(&creds("abcDEF0123456789-_")).is_ok());
        assert_eq!(token(&creds("bad token\r\nx: y")), Err(CollectError::InvalidInput));
        assert_eq!(token(&creds("")), Err(CollectError::InvalidInput));
        assert_eq!(token(&Credentials::new()), Err(CollectError::InvalidInput));
    }

    #[test]
    fn rate_limit_waits_only_briefly() {
        let now = chrono::Utc::now().timestamp();
        assert_eq!(rate_wait(Some(&now.to_string())), Some(0));
        assert!(rate_wait(Some(&(now + 5).to_string())).is_some_and(|w| w <= 5));
        assert_eq!(rate_wait(Some(&(now + 3600).to_string())), None);
        assert_eq!(rate_wait(None), Some(1));
    }
}
