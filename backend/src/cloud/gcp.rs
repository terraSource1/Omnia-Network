// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B: Google Cloud (service-account JWT, Compute, Storage, Cloud SQL, IAM audit config).
//!
//! Read-only: one OAuth2 JWT-bearer token POST, then `GET`s (paging by `nextPageToken`), plus the project
//! IAM policy read, which Google exposes only as a POST (`Client::post_gcp_iam_read`). The HTTP reader,
//! the resource budget and the firewall rule evaluation are shared with `azure`.
//! Google encrypts every disk, snapshot, bucket and Cloud SQL instance at rest, so `encrypted` is true.

#[path = "gcp_jwt.rs"]
mod jwt;

use super::azure::{access_token, effective_rules, list_or_null, opt, port_range, text, Out, RawRule, Reader, ALL_PORTS, MAX_PAGES};
use crate::cloud::http::Client;
use crate::cloud::model::{clean, Caps, Collection, CollectError, Credentials};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::{json, Value};
use std::collections::HashMap;

const COMPUTE: &str = "https://compute.googleapis.com/compute/v1/projects";
const STORAGE: &str = "https://storage.googleapis.com/storage/v1";
const SQLADMIN: &str = "https://sqladmin.googleapis.com/v1/projects";
const RESOURCE_MANAGER: &str = "https://cloudresourcemanager.googleapis.com/v1/projects";
const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const MAX_PROJECTS: usize = 50;
const PUBLIC_MEMBERS: [&str; 2] = ["allUsers", "allAuthenticatedUsers"];
/// `auditConfigs` services that count for `audit_log` (all services, or one Omnia reads).
const AUDITED_SERVICES: [&str; 6] =
    ["allServices", "compute.googleapis.com", "storage.googleapis.com", "cloudsql.googleapis.com", "iam.googleapis.com", "cloudresourcemanager.googleapis.com"];
const AUDIT_LOG_TYPES: [&str; 3] = ["DATA_READ", "DATA_WRITE", "ADMIN_READ"];

struct Settings {
    account: jwt::ServiceAccount,
    projects: Vec<String>,
}

/// Project ids: lower-case letters, digits, hyphens (and the legacy `domain:` prefix).
fn valid_project(p: &str) -> bool {
    !p.is_empty() && p.len() <= 100 && p.starts_with(|c: char| c.is_ascii_lowercase()) && p.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-.:".contains(c))
}

/// Credentials `{service_account_json}` (the key file, as text or object), config `{project_ids: []}`
/// (empty = the service account's own project).
fn settings(creds: &Credentials, config: &Value) -> Result<Settings, CollectError> {
    let raw = match creds.get("service_account_json") {
        Some(Value::String(s)) => s.clone(),
        Some(v @ Value::Object(_)) => v.to_string(),
        _ => return Err(CollectError::InvalidInput),
    };
    let account = jwt::parse_service_account(&raw)?;
    let mut projects: Vec<String> = Vec::new();
    match config.get("project_ids") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for item in items {
                let p = item.as_str().map(str::trim).unwrap_or_default().to_string();
                if !valid_project(&p) {
                    return Err(CollectError::InvalidInput);
                }
                if !projects.contains(&p) {
                    projects.push(p);
                }
            }
        }
        Some(_) => return Err(CollectError::InvalidInput),
    }
    if projects.is_empty() {
        if !valid_project(&account.project_id) {
            return Err(CollectError::InvalidInput);
        }
        projects.push(account.project_id.clone());
    }
    if projects.len() > MAX_PROJECTS {
        return Err(CollectError::InvalidInput);
    }
    Ok(Settings { account, projects })
}

async fn token(client: &Client, account: &jwt::ServiceAccount) -> Result<String, CollectError> {
    let assertion = jwt::assertion(account, chrono::Utc::now().timestamp())?;
    access_token(&client.post_form(jwt::TOKEN_URL, &[("grant_type", JWT_BEARER), ("assertion", assertion.as_str())]).await?)
}

/// Every item of a Google list (`field` of the page, or of each scope of an aggregated list), following
/// `nextPageToken`, at most `limit`.
async fn google_list(reader: &mut Reader<'_>, url: &str, field: &str, aggregated: bool, limit: usize) -> Result<Vec<Value>, CollectError> {
    let mut items: Vec<Value> = Vec::new();
    let mut page_token: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let page_url = match &page_token {
            None => url.to_string(),
            Some(t) => format!("{url}{}pageToken={}", if url.contains('?') { '&' } else { '?' }, utf8_percent_encode(t, NON_ALPHANUMERIC)),
        };
        let page = reader.get_json(&page_url).await?;
        let found: Vec<&Value> = if aggregated {
            page.get("items")
                .and_then(Value::as_object)
                .into_iter()
                .flat_map(|scopes| scopes.values())
                .filter_map(|scope| scope.get(field).and_then(Value::as_array))
                .flatten()
                .collect()
        } else {
            page.get(field).and_then(Value::as_array).into_iter().flatten().collect()
        };
        if items.len() + found.len() > limit {
            return Err(CollectError::BadAnswer);
        }
        items.extend(found.into_iter().cloned());
        let next = page.get("nextPageToken").and_then(Value::as_str).filter(|t| !t.is_empty()).map(str::to_string);
        if next.is_none() || next == page_token {
            return Ok(items);
        }
        page_token = next;
    }
    Err(CollectError::BadAnswer)
}

/// A Google list of one project; a failure is recorded as not checked and the sync goes on.
async fn listed(reader: &mut Reader<'_>, out: &mut Out, api: &str, project: &str, url: &str, field: &str, aggregated: bool) -> Option<Vec<Value>> {
    match google_list(reader, url, field, aggregated, out.max()).await {
        Ok(items) => Some(items),
        Err(code) => {
            out.not_checked(&format!("{api} {project}"), code);
            None
        }
    }
}

/// The last path segment of a Google resource URL.
fn last(url: &str) -> String {
    clean(url.rsplit('/').next().unwrap_or_default())
}

/// A resource link reduced to `projects/…` (links come back with varying hosts and versions).
fn short_link(url: &str) -> String {
    clean(url.find("projects/").map(|i| &url[i..]).unwrap_or(url))
}

/// The id of a Google resource (a number sent as string).
fn gid(v: &Value) -> Option<String> {
    match v.get("id") {
        Some(Value::String(s)) if !s.is_empty() => Some(clean(s)),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

fn strs(v: &Value, key: &str) -> Vec<String> {
    v.get(key).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(clean).collect()
}

/// True when an IAM policy grants anything to everyone (`allUsers` / `allAuthenticatedUsers`).
fn policy_public(policy: &Value) -> bool {
    policy
        .get("bindings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(|b| b.get("members").and_then(Value::as_array).into_iter().flatten())
        .any(|m| m.as_str().is_some_and(|m| PUBLIC_MEMBERS.contains(&m)))
}

/// What the firewall matching needs from one instance.
struct Instance {
    id: String,
    networks: Vec<String>,
    tags: Vec<String>,
    accounts: Vec<String>,
}

fn instance_facts(v: &Value, id: &str) -> Instance {
    let nics = v.get("networkInterfaces").and_then(Value::as_array).cloned().unwrap_or_default();
    Instance {
        id: id.to_string(),
        networks: nics.iter().filter_map(|n| n.get("network").and_then(Value::as_str)).map(short_link).collect(),
        tags: v.pointer("/tags/items").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(clean).collect(),
        accounts: v.get("serviceAccounts").and_then(Value::as_array).into_iter().flatten().filter_map(|a| text(a, "/email")).collect(),
    }
}

/// One GCP firewall as raw rules (one per allowed/denied entry); empty when disabled.
fn firewall_rules(fw: &Value) -> Vec<RawRule> {
    if fw.get("disabled").and_then(Value::as_bool) == Some(true) {
        return Vec::new();
    }
    let inbound = fw.get("direction").and_then(Value::as_str).unwrap_or("INGRESS") != "EGRESS";
    let mut remotes: Vec<String> = if inbound {
        let mut r = strs(fw, "sourceRanges");
        r.extend(strs(fw, "sourceTags").into_iter().map(|t| format!("tag:{t}")));
        r.extend(strs(fw, "sourceServiceAccounts").into_iter().map(|a| format!("sa:{a}")));
        r
    } else {
        strs(fw, "destinationRanges")
    };
    if remotes.is_empty() {
        // Google's default when no source/destination is given
        remotes.push("0.0.0.0/0".to_string());
    }
    let remotes: Vec<String> = remotes.into_iter().map(|r| r.to_ascii_lowercase()).collect();
    let mut targets: Vec<String> = strs(fw, "targetTags").into_iter().map(|t| format!("tag:{t}")).collect();
    targets.extend(strs(fw, "targetServiceAccounts").into_iter().map(|a| format!("sa:{a}")));
    targets.sort();
    let network = fw.get("network").and_then(Value::as_str).map(short_link).unwrap_or_default();
    let priority = fw.get("priority").and_then(Value::as_i64).unwrap_or(1000);
    let mut rules = Vec::new();
    for (key, allow) in [("allowed", true), ("denied", false)] {
        for entry in fw.get(key).and_then(Value::as_array).into_iter().flatten() {
            let protocol = match entry.get("IPProtocol").and_then(Value::as_str).unwrap_or_default().to_ascii_lowercase().as_str() {
                "tcp" | "6" => "tcp",
                "udp" | "17" => "udp",
                "icmp" | "1" => "icmp",
                "all" => "all",
                _ => continue,
            };
            let listed: Vec<String> = strs(entry, "ports");
            let ports: Vec<(u16, u16)> = if listed.is_empty() || protocol == "icmp" || protocol == "all" {
                vec![ALL_PORTS]
            } else {
                listed.iter().filter_map(|p| port_range(p)).collect()
            };
            rules.push(RawRule { inbound, allow, priority, protocol, ports, remotes: remotes.clone(), network: network.clone(), targets: targets.clone() });
        }
    }
    rules
}

/// True when an enabled firewall applies to an instance (same network; no targets, or a shared tag/account).
fn applies(fw: &Value, inst: &Instance) -> bool {
    if fw.get("disabled").and_then(Value::as_bool) == Some(true) {
        return false;
    }
    let network = fw.get("network").and_then(Value::as_str).map(short_link).unwrap_or_default();
    if !inst.networks.contains(&network) {
        return false;
    }
    let tags = strs(fw, "targetTags");
    let accounts = strs(fw, "targetServiceAccounts");
    (tags.is_empty() && accounts.is_empty()) || tags.iter().any(|t| inst.tags.contains(t)) || accounts.iter().any(|a| inst.accounts.contains(a))
}

/// One cheap identity call: token, then GET of each project.
pub async fn test(client: &Client, creds: &Credentials, config: &Value) -> Result<(), CollectError> {
    let s = settings(creds, config)?;
    let token = token(client, &s.account).await?;
    let mut reader = Reader::new(client, &token);
    for project in &s.projects {
        reader.get_json(&format!("{RESOURCE_MANAGER}/{project}")).await?;
    }
    Ok(())
}

/// Everything readable, normalised (`cloud::model`); missing permissions go to `not_checked`.
pub async fn collect(client: &Client, creds: &Credentials, config: &Value, caps: &Caps) -> Collection {
    let mut out = Out::new(caps);
    let s = match settings(creds, config) {
        Ok(s) => s,
        Err(code) => {
            out.not_checked("gcp settings", code);
            return out.finish();
        }
    };
    let token = match token(client, &s.account).await {
        Ok(t) => t,
        Err(code) => {
            out.not_checked("oauth2.googleapis.com token", code);
            return out.finish();
        }
    };
    drop(s.account);
    let mut reader = Reader::new(client, &token);
    for project in &s.projects {
        collect_compute(&mut reader, &mut out, project).await;
        collect_snapshots(&mut reader, &mut out, project).await;
        collect_buckets(&mut reader, &mut out, project).await;
        collect_sql(&mut reader, &mut out, project).await;
        collect_audit_config(&mut reader, &mut out, project).await;
    }
    out.finish()
}

async fn collect_compute(reader: &mut Reader<'_>, out: &mut Out, project: &str) {
    let instances = listed(reader, out, "compute.instances", project, &format!("{COMPUTE}/{project}/aggregated/instances?maxResults=500"), "instances", true).await;
    let firewalls = listed(reader, out, "compute.firewalls", project, &format!("{COMPUTE}/{project}/global/firewalls?maxResults=500"), "items", false).await;
    let disks = listed(reader, out, "compute.disks", project, &format!("{COMPUTE}/{project}/aggregated/disks?maxResults=500"), "disks", true).await;

    let facts: Vec<(Value, Instance)> =
        instances.iter().flatten().filter_map(|v| gid(v).map(|id| (v.clone(), instance_facts(v, &id)))).collect();
    // instance link (`projects/p/zones/z/instances/n`) → id, for disk users
    let by_link: HashMap<String, String> =
        facts.iter().filter_map(|(v, i)| v.get("selfLink").and_then(Value::as_str).map(|l| (short_link(l), i.id.clone()))).collect();
    let disk_image: Option<HashMap<String, Option<String>>> = disks.as_ref().map(|list| {
        list.iter().filter_map(|d| Some((short_link(d.get("selfLink")?.as_str()?), d.get("sourceImage").and_then(Value::as_str).map(last)))).collect()
    });
    let networks: Vec<String> = {
        let mut all: Vec<String> = facts.iter().flat_map(|(_, i)| i.networks.clone()).collect();
        all.sort();
        all.dedup();
        all
    };

    for (v, inst) in &facts {
        let firewall_ids = firewalls.as_ref().map(|list| {
            let mut ids: Vec<String> = list.iter().filter(|fw| applies(fw, inst)).filter_map(gid).collect();
            ids.extend(inst.networks.iter().map(|n| format!("{n}#implied")));
            ids
        });
        push_instance(out, v, inst, disk_image.as_ref(), firewall_ids);
    }

    if let Some(list) = &firewalls {
        let raw: Vec<RawRule> = list.iter().flat_map(firewall_rules).collect();
        for fw in list {
            let Some(id) = gid(fw) else { continue };
            let rules: Vec<Value> = firewall_rules(fw).iter().flat_map(|r| effective_rules(r, &raw)).collect();
            let attached: Vec<String> = facts.iter().filter(|(_, i)| applies(fw, i)).map(|(_, i)| i.id.clone()).collect();
            out.push("firewall", &id, "global", &text(fw, "/name").unwrap_or_default(), json!({"rules": rules, "attached_to": attached}));
        }
        // Every VPC has implied rules: all ingress denied, all egress allowed.
        for network in &networks {
            let attached: Vec<String> = facts.iter().filter(|(_, i)| i.networks.contains(network)).map(|(_, i)| i.id.clone()).collect();
            let rules = json!([{"direction": "out", "protocol": "all", "port_from": 0, "port_to": 65535, "sources": ["0.0.0.0/0"]}]);
            out.push("firewall", &format!("{network}#implied"), "global", &format!("implied rules {}", last(network)), json!({"rules": rules, "attached_to": attached}));
        }
    }

    for d in disks.iter().flatten() {
        let Some(id) = gid(d) else { continue };
        let user = d.get("users").and_then(Value::as_array).and_then(|u| u.first()).and_then(Value::as_str).map(short_link);
        let attached_to = user.map(|u| by_link.get(&u).cloned().unwrap_or(u));
        let scope = d.get("zone").or_else(|| d.get("region")).and_then(Value::as_str).map(last).unwrap_or_default();
        let size = d.get("sizeGb").and_then(|s| s.as_str().and_then(|s| s.parse::<i64>().ok()).or_else(|| s.as_i64()));
        let data = json!({"encrypted": true, "attached_to": opt(attached_to), "size_gb": size});
        out.push("disk", &id, &scope, &text(d, "/name").unwrap_or_default(), data);
    }
}

/// One instance (and a `public_ip` per external address); `image` is null when disks were not readable.
fn push_instance(out: &mut Out, v: &Value, inst: &Instance, disk_image: Option<&HashMap<String, Option<String>>>, firewall_ids: Option<Vec<String>>) {
    let nics = v.get("networkInterfaces").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut public_ips: Vec<String> = Vec::new();
    let mut private_ips: Vec<String> = Vec::new();
    for n in &nics {
        private_ips.extend(text(n, "/networkIP"));
        private_ips.extend(text(n, "/ipv6Address"));
        for c in n.get("accessConfigs").and_then(Value::as_array).into_iter().flatten() {
            public_ips.extend(text(c, "/natIP"));
        }
        for c in n.get("ipv6AccessConfigs").and_then(Value::as_array).into_iter().flatten() {
            public_ips.extend(text(c, "/externalIpv6"));
        }
    }
    let boot = v.get("disks").and_then(Value::as_array).into_iter().flatten().find(|d| d.get("boot").and_then(Value::as_bool) == Some(true));
    let image = boot
        .and_then(|b| b.get("source").and_then(Value::as_str))
        .and_then(|src| disk_image.and_then(|m| m.get(&short_link(src)).cloned().flatten()));
    let os = boot.and_then(|b| b.get("licenses").and_then(Value::as_array)).and_then(|l| l.first()).and_then(Value::as_str).map(last);
    let zone = v.get("zone").and_then(Value::as_str).map(last).unwrap_or_default();
    let name = text(v, "/name").unwrap_or_default();
    let data = json!({
        "state": opt(text(v, "/status").map(|s| s.to_ascii_lowercase())),
        "instance_type": opt(v.get("machineType").and_then(Value::as_str).map(last)),
        "image": opt(image),
        "os": opt(os),
        "public_ips": public_ips,
        "private_ips": private_ips,
        "hostname": opt(text(v, "/hostname").or_else(|| Some(name.clone()).filter(|n| !n.is_empty()))),
        "firewall_ids": list_or_null(firewall_ids),
    });
    if out.push("vm", &inst.id, &zone, &name, data) {
        for ip in &public_ips {
            out.push("public_ip", ip, &zone, ip, json!({"ip": ip, "attached_to": inst.id}));
        }
    }
}

/// GETs an IAM policy unless an earlier one of the same API failed; returns whether it is public.
async fn iam_public(reader: &mut Reader<'_>, out: &mut Out, failed: &mut bool, api: &str, url: &str) -> Option<bool> {
    if *failed {
        return None;
    }
    match reader.get_json(url).await {
        Ok(policy) => Some(policy_public(&policy)),
        Err(code) => {
            *failed = true;
            out.not_checked(api, code);
            None
        }
    }
}

fn safe_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 222 && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_.".contains(c)) && !name.contains("..")
}

async fn collect_snapshots(reader: &mut Reader<'_>, out: &mut Out, project: &str) {
    let Some(snapshots) = listed(reader, out, "compute.snapshots", project, &format!("{COMPUTE}/{project}/global/snapshots?maxResults=500"), "items", false).await
    else {
        return;
    };
    let api = format!("compute.snapshots.getIamPolicy {project}");
    let mut failed = false;
    for s in &snapshots {
        let (Some(id), Some(name)) = (gid(s), text(s, "/name")) else { continue };
        let public = if safe_name(&name) {
            iam_public(reader, out, &mut failed, &api, &format!("{COMPUTE}/{project}/global/snapshots/{name}/getIamPolicy")).await
        } else {
            None
        };
        let region = strs(s, "storageLocations").into_iter().next().unwrap_or_else(|| "global".to_string());
        out.push("snapshot", &id, &region, &name, json!({"encrypted": true, "public": public}));
    }
}

async fn collect_buckets(reader: &mut Reader<'_>, out: &mut Out, project: &str) {
    let url = format!("{STORAGE}/b?project={project}&maxResults=500");
    let Some(buckets) = listed(reader, out, "storage.buckets", project, &url, "items", false).await else { return };
    let api = format!("storage.buckets.getIamPolicy {project}");
    let mut failed = false;
    for b in &buckets {
        let Some(name) = text(b, "/name") else { continue };
        let prevented = b.pointer("/iamConfiguration/publicAccessPrevention").and_then(Value::as_str) == Some("enforced");
        let public = if prevented {
            Some(false)
        } else if safe_name(&name) {
            iam_public(reader, out, &mut failed, &api, &format!("{STORAGE}/b/{name}/iam")).await
        } else {
            None
        };
        let region = text(b, "/location").map(|l| l.to_ascii_lowercase()).unwrap_or_default();
        out.push("bucket", &name, &region, &name, json!({"public": public, "encrypted": true}));
    }
}

async fn collect_sql(reader: &mut Reader<'_>, out: &mut Out, project: &str) {
    let Some(instances) = listed(reader, out, "sqladmin.instances", project, &format!("{SQLADMIN}/{project}/instances"), "items", false).await else {
        return;
    };
    for i in &instances {
        let Some(name) = text(i, "/name") else { continue };
        let ipv4 = i.pointer("/settings/ipConfiguration/ipv4Enabled").and_then(Value::as_bool);
        // authorised networks only apply to the public IPv4 address
        let networks: Option<Vec<String>> = match ipv4 {
            Some(true) => Some(
                i.pointer("/settings/ipConfiguration/authorizedNetworks").and_then(Value::as_array).into_iter().flatten().filter_map(|n| text(n, "/value")).collect(),
            ),
            Some(false) => Some(Vec::new()),
            None => None,
        };
        let public = networks.as_ref().map(|n| ipv4 == Some(true) && n.iter().any(|v| v == "0.0.0.0/0" || v == "::/0"));
        let data = json!({
            "engine": opt(text(i, "/databaseVersion").map(|e| e.to_ascii_lowercase())),
            "public": public,
            "encrypted": true,
            "authorized_networks": list_or_null(networks),
        });
        out.push("database", &format!("{project}:{name}"), &text(i, "/region").unwrap_or_default(), &name, data);
    }
}

/// Data Access audit logging set in the project IAM policy (`auditConfigs`) for all services or one of
/// the services Omnia reads. Admin Activity logs are always on in Google Cloud and need no setting.
/// The policy is project-wide, so `all_regions` is true when enabled (null otherwise, as for Azure).
fn audit_enabled(policy: &Value) -> bool {
    policy.get("auditConfigs").and_then(Value::as_array).into_iter().flatten().any(|c| {
        let service = c.get("service").and_then(Value::as_str).unwrap_or_default();
        AUDITED_SERVICES.contains(&service)
            && c.get("auditLogConfigs").and_then(Value::as_array).into_iter().flatten().any(|l| {
                l.get("logType").and_then(Value::as_str).is_some_and(|t| AUDIT_LOG_TYPES.contains(&t))
            })
    })
}

async fn collect_audit_config(reader: &mut Reader<'_>, out: &mut Out, project: &str) {
    let url = format!("{RESOURCE_MANAGER}/{project}:getIamPolicy");
    match reader.gcp_iam_read_json(&url, &json!({"options": {"requestedPolicyVersion": 3}})).await {
        Ok(policy) => {
            let enabled = audit_enabled(&policy);
            let data = json!({"enabled": enabled, "all_regions": if enabled { Value::Bool(true) } else { Value::Null }});
            out.push("audit_log", &format!("projects/{project}/auditConfigs"), "global", &format!("audit config {project}"), data);
        }
        Err(code) => out.not_checked(&format!("cloudresourcemanager.projects.getIamPolicy {project}"), code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_rules_follow_google_defaults() {
        let fw = json!({"network": "https://www.googleapis.com/compute/v1/projects/p/global/networks/default", "direction": "INGRESS",
            "allowed": [{"IPProtocol": "tcp", "ports": ["22", "8000-8100"]}, {"IPProtocol": "esp"}], "targetTags": ["web"]});
        let rules = firewall_rules(&fw);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].ports, vec![(22, 22), (8000, 8100)]);
        assert_eq!(rules[0].remotes, vec!["0.0.0.0/0"], "no source means 0.0.0.0/0");
        assert_eq!(rules[0].priority, 1000);
        assert_eq!(rules[0].network, "projects/p/global/networks/default");
        assert!(firewall_rules(&json!({"disabled": true, "allowed": [{"IPProtocol": "all"}]})).is_empty());
    }

    #[test]
    fn audit_configs() {
        let on = json!({"auditConfigs": [{"service": "allServices", "auditLogConfigs": [{"logType": "DATA_WRITE"}]}]});
        let storage = json!({"auditConfigs": [{"service": "storage.googleapis.com", "auditLogConfigs": [{"logType": "ADMIN_READ"}]}]});
        let other = json!({"auditConfigs": [{"service": "pubsub.googleapis.com", "auditLogConfigs": [{"logType": "DATA_READ"}]}]});
        let empty = json!({"auditConfigs": [{"service": "allServices", "auditLogConfigs": []}]});
        assert!(audit_enabled(&on) && audit_enabled(&storage));
        assert!(!audit_enabled(&other) && !audit_enabled(&empty) && !audit_enabled(&json!({"bindings": []})));
    }

    #[test]
    fn public_iam_members() {
        assert!(policy_public(&json!({"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]})));
        assert!(!policy_public(&json!({"bindings": [{"role": "roles/viewer", "members": ["user:a@example.com"]}]})));
        assert!(!policy_public(&json!({})));
    }

    #[test]
    fn names_are_checked_before_building_urls() {
        assert!(valid_project("omnia-test-project"));
        assert!(!valid_project("../x"));
        assert!(!valid_project("Proj"));
        assert!(safe_name("my-bucket.example"));
        assert!(!safe_name("a/../b"));
        assert!(!safe_name("a?b"));
        assert_eq!(short_link("https://compute.googleapis.com/compute/v1/projects/p/zones/z/instances/i"), "projects/p/zones/z/instances/i");
    }
}
