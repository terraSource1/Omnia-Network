// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B: Azure (client-credentials token, Compute, Network, Storage, SQL, Monitor).
//!
//! Read-only: one OAuth2 token POST, then ARM `GET`s with pinned api-versions. Paging follows `nextLink`
//! only on `management.azure.com`. Errors become `CollectError` codes; provider answers are never echoed.
//! The HTTP reader, the resource budget and the firewall rule evaluation below are shared with `gcp`.

use crate::cloud::http::{Answer, Client};
use crate::cloud::model::{clean, Caps, Collection, CollectError, Credentials, Resource};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::Duration;

const ARM: &str = "https://management.azure.com";
const LOGIN: &str = "https://login.microsoftonline.com";
const ARM_SCOPE: &str = "https://management.azure.com/.default";
const SUBSCRIPTIONS_API: &str = "2022-12-01";
const COMPUTE_API: &str = "2024-07-01";
const DISKS_API: &str = "2024-03-02";
const NETWORK_API: &str = "2024-05-01";
const STORAGE_API: &str = "2023-05-01";
const SQL_API: &str = "2021-11-01";
const DIAGNOSTICS_API: &str = "2021-05-01-preview";
const MAX_SUBSCRIPTIONS: usize = 50;
/// Activity-log categories (or category groups) that make an export an audit log.
const AUDIT_CATEGORIES: [&str; 4] = ["administrative", "security", "alllogs", "audit"];

// ---------------------------------------------------------------------------------------------
// Shared with `gcp`: the bearer reader, the resource budget, small JSON helpers, firewall rules.
// ---------------------------------------------------------------------------------------------

/// Longest total wait for rate limits in one sync, then `rate_limited`.
pub(super) const MAX_RATE_WAIT: Duration = Duration::from_secs(30);
const DEFAULT_RETRY: Duration = Duration::from_secs(2);

/// GETs with a bearer token, waiting on 429 within `MAX_RATE_WAIT`. After a 401 every later call fails
/// fast with `auth_failed` (no more requests with a refused token).
pub(super) struct Reader<'a> {
    client: &'a Client,
    bearer: String,
    waited: Duration,
    auth_lost: bool,
}

impl<'a> Reader<'a> {
    pub(super) fn new(client: &'a Client, token: &str) -> Self {
        Self { client, bearer: format!("Bearer {token}"), waited: Duration::ZERO, auth_lost: false }
    }

    pub(super) async fn get_json(&mut self, url: &str) -> Result<Value, CollectError> {
        self.read_json(url, None).await
    }

    /// Google's project IAM policy read (a POST with a JSON body, `Client::post_gcp_iam_read`).
    pub(super) async fn gcp_iam_read_json(&mut self, url: &str, body: &Value) -> Result<Value, CollectError> {
        self.read_json(url, Some(body)).await
    }

    async fn read_json(&mut self, url: &str, gcp_iam_body: Option<&Value>) -> Result<Value, CollectError> {
        if self.auth_lost {
            return Err(CollectError::AuthFailed);
        }
        loop {
            let headers = [("authorization", self.bearer.clone())];
            let answer = match gcp_iam_body {
                None => self.client.get(url, &headers).await?,
                Some(body) => self.client.post_gcp_iam_read(url, &headers, body.to_string().into_bytes()).await?,
            };
            match answer.status {
                200 => return serde_json::from_slice(&answer.body).map_err(|_| CollectError::BadAnswer),
                401 => {
                    self.auth_lost = true;
                    return Err(CollectError::AuthFailed);
                }
                403 => return Err(CollectError::PermissionDenied),
                429 => self.wait(&answer).await?,
                _ => return Err(CollectError::BadAnswer),
            }
        }
    }

    async fn wait(&mut self, answer: &Answer) -> Result<(), CollectError> {
        let asked = answer
            .header("retry-after")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_RETRY)
            .max(Duration::from_secs(1));
        if self.waited + asked > MAX_RATE_WAIT {
            return Err(CollectError::RateLimited);
        }
        tokio::time::sleep(asked).await;
        self.waited += asked;
        Ok(())
    }
}

/// Most pages one list may read (a guard against a provider that never stops paging).
pub(super) const MAX_PAGES: usize = 1000;

/// The bearer token of an OAuth2 token answer (Azure and Google); a refusal is `auth_failed`.
pub(super) fn access_token(answer: &Answer) -> Result<String, CollectError> {
    match answer.status {
        200 => {}
        400 | 401 => return Err(CollectError::AuthFailed),
        403 => return Err(CollectError::PermissionDenied),
        429 => return Err(CollectError::RateLimited),
        _ => return Err(CollectError::BadAnswer),
    }
    let body: Value = serde_json::from_slice(&answer.body).map_err(|_| CollectError::BadAnswer)?;
    body.get("access_token")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty() && t.len() < 16 * 1024 && t.chars().all(|c| c.is_ascii_graphic()))
        .map(str::to_string)
        .ok_or(CollectError::BadAnswer)
}

/// `not_checked` api name used when the resource cap stopped the sync from storing more.
pub(super) const CAP_API: &str = "resource_limit";

/// The result being built: resources up to `Caps.max_resources`, and what could not be read.
pub(super) struct Out {
    collection: Collection,
    max: usize,
}

impl Out {
    pub(super) fn new(caps: &Caps) -> Self {
        Self { collection: Collection::default(), max: caps.max_resources }
    }

    /// Adds one resource (names cleaned); false once the cap is reached (recorded as not checked).
    pub(super) fn push(&mut self, kind: &str, provider_id: &str, region: &str, name: &str, data: Value) -> bool {
        if self.collection.resources.len() >= self.max {
            self.not_checked(CAP_API, CollectError::BadAnswer);
            return false;
        }
        let resource = Resource { kind: kind.to_string(), provider_id: clean(provider_id), region: clean(region), name: clean(name), data };
        self.collection.resources.push(resource);
        true
    }

    /// Records an API that could not be read (once per api name).
    pub(super) fn not_checked(&mut self, api: &str, code: CollectError) {
        let api = clean(api);
        if !self.collection.not_checked.iter().any(|(a, _)| *a == api) {
            self.collection.not_checked.push((api, code));
        }
    }

    /// Most items one list may hold in memory (the resource cap).
    pub(super) fn max(&self) -> usize {
        self.max
    }

    pub(super) fn finish(self) -> Collection {
        self.collection
    }
}

/// The string at a JSON pointer, cleaned; None when absent or empty.
pub(super) fn text(v: &Value, pointer: &str) -> Option<String> {
    v.pointer(pointer).and_then(Value::as_str).map(clean).filter(|s| !s.is_empty())
}

/// Some(text) → string, None → null.
pub(super) fn opt(s: Option<String>) -> Value {
    s.map(Value::String).unwrap_or(Value::Null)
}

/// Strings → JSON array, or null when the source could not be read.
pub(super) fn list_or_null(items: Option<Vec<String>>) -> Value {
    items.map(|v| Value::Array(v.into_iter().map(Value::String).collect())).unwrap_or(Value::Null)
}

/// One firewall rule as the provider states it, before deny/priority evaluation.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct RawRule {
    pub inbound: bool,
    pub allow: bool,
    /// Lower is evaluated first (Azure and GCP priority).
    pub priority: i64,
    /// "tcp" | "udp" | "icmp" | "all"
    pub protocol: &'static str,
    pub ports: Vec<(u16, u16)>,
    /// The remote side (sources inbound, destinations outbound), lower-case; "*" = every address.
    pub remotes: Vec<String>,
    /// Rules shadow each other only inside one network (Azure: the NSG; GCP: the VPC).
    pub network: String,
    /// Empty = every machine of the network (GCP target tags / service accounts).
    pub targets: Vec<String>,
}

pub(super) const ALL_PORTS: (u16, u16) = (0, 65535);

/// "22", "1000-2000", "*" → a port range.
pub(super) fn port_range(raw: &str) -> Option<(u16, u16)> {
    let raw = raw.trim();
    if raw == "*" {
        return Some(ALL_PORTS);
    }
    let (from, to) = raw.split_once('-').unwrap_or((raw, raw));
    let (from, to) = (from.trim().parse::<u16>().ok()?, to.trim().parse::<u16>().ok()?);
    (from <= to).then_some((from, to))
}

fn subtract(range: (u16, u16), cut: (u16, u16)) -> Vec<(u16, u16)> {
    if cut.1 < range.0 || cut.0 > range.1 {
        return vec![range];
    }
    let mut rest = Vec::new();
    if cut.0 > range.0 {
        rest.push((range.0, cut.0 - 1));
    }
    if cut.1 < range.1 {
        rest.push((cut.1 + 1, range.1));
    }
    rest
}

fn covers(deny_remotes: &[String], remote: &str) -> bool {
    if deny_remotes.iter().any(|d| d == "*" || d == remote) {
        return true;
    }
    match remote.parse::<ipnet::IpNet>() {
        Ok(ipnet::IpNet::V4(_)) => deny_remotes.iter().any(|d| d == "0.0.0.0/0"),
        Ok(ipnet::IpNet::V6(_)) => deny_remotes.iter().any(|d| d == "::/0"),
        Err(_) => false,
    }
}

/// True when `deny` is evaluated before `allow` (ties go to the deny, as in GCP) and blocks every remote
/// address `allow` lets in. Partial overlaps are not subtracted: an open port is never hidden.
fn shadows(deny: &RawRule, allow: &RawRule) -> bool {
    !deny.allow
        && deny.inbound == allow.inbound
        && deny.priority <= allow.priority
        && deny.network == allow.network
        && (deny.targets.is_empty() || deny.targets == allow.targets)
        && (deny.protocol == "all" || deny.protocol == allow.protocol)
        && allow.remotes.iter().all(|r| covers(&deny.remotes, r))
}

/// The model rules (`firewall.rules[]`) an allow rule still grants after the denies evaluated before it.
/// Only ALLOW rules produce model rules; "*"/"Internet" become `0.0.0.0/0` and `::/0`.
pub(super) fn effective_rules(allow: &RawRule, all: &[RawRule]) -> Vec<Value> {
    if !allow.allow {
        return Vec::new();
    }
    let mut ports = allow.ports.clone();
    for deny in all.iter().filter(|d| shadows(d, allow)) {
        for cut in &deny.ports {
            ports = ports.into_iter().flat_map(|r| subtract(r, *cut)).collect();
        }
    }
    let mut remotes: Vec<String> = Vec::new();
    for r in &allow.remotes {
        let mapped: Vec<&str> = match r.as_str() {
            "*" | "internet" => vec!["0.0.0.0/0", "::/0"],
            other => vec![other],
        };
        for m in mapped {
            if !remotes.iter().any(|x| x == m) {
                remotes.push(clean(m));
            }
        }
    }
    let direction = if allow.inbound { "in" } else { "out" };
    ports
        .into_iter()
        .map(|(from, to)| {
            let (port_from, port_to) = if allow.protocol == "icmp" { (Value::Null, Value::Null) } else { (json!(from), json!(to)) };
            json!({"direction": direction, "protocol": allow.protocol, "port_from": port_from, "port_to": port_to, "sources": remotes})
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Azure
// ---------------------------------------------------------------------------------------------

struct Settings {
    tenant: String,
    client_id: String,
    secret: String,
    subscriptions: Vec<String>,
}

fn is_guid(s: &str) -> bool {
    s.len() == 36 && s.chars().enumerate().all(|(i, c)| if [8, 13, 18, 23].contains(&i) { c == '-' } else { c.is_ascii_hexdigit() })
}

/// Credentials `{client_secret}`, config `{tenant_id, client_id, subscription_ids: []}` (empty = every
/// subscription the app registration can read).
fn settings(creds: &Credentials, config: &Value) -> Result<Settings, CollectError> {
    let tenant = config.get("tenant_id").and_then(Value::as_str).unwrap_or_default().trim().to_string();
    let client_id = config.get("client_id").and_then(Value::as_str).unwrap_or_default().trim().to_string();
    let secret = creds.get("client_secret").and_then(Value::as_str).unwrap_or_default().to_string();
    let tenant_ok = !tenant.is_empty() && tenant.len() <= 64 && tenant.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    if !tenant_ok || !is_guid(&client_id) || secret.is_empty() || secret.len() > 1024 {
        return Err(CollectError::InvalidInput);
    }
    let mut subscriptions = Vec::new();
    match config.get("subscription_ids") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for item in items {
                let id = item.as_str().map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
                if !is_guid(&id) {
                    return Err(CollectError::InvalidInput);
                }
                if !subscriptions.contains(&id) {
                    subscriptions.push(id);
                }
            }
        }
        Some(_) => return Err(CollectError::InvalidInput),
    }
    if subscriptions.len() > MAX_SUBSCRIPTIONS {
        return Err(CollectError::InvalidInput);
    }
    Ok(Settings { tenant, client_id, secret, subscriptions })
}

async fn token(client: &Client, s: &Settings) -> Result<String, CollectError> {
    let url = format!("{LOGIN}/{}/oauth2/v2.0/token", s.tenant);
    let form = [("grant_type", "client_credentials"), ("client_id", s.client_id.as_str()), ("client_secret", s.secret.as_str()), ("scope", ARM_SCOPE)];
    access_token(&client.post_form(&url, &form).await?)
}

/// Every item of an ARM list, following `nextLink` (only on management.azure.com), at most `limit`.
async fn arm_list(reader: &mut Reader<'_>, first: String, limit: usize) -> Result<Vec<Value>, CollectError> {
    let mut items = Vec::new();
    let mut next = Some(first);
    let mut pages = 0;
    while let Some(url) = next.take() {
        pages += 1;
        if pages > MAX_PAGES {
            return Err(CollectError::BadAnswer);
        }
        let page = reader.get_json(&url).await?;
        let values = page.get("value").and_then(Value::as_array).ok_or(CollectError::BadAnswer)?;
        if items.len() + values.len() > limit {
            return Err(CollectError::BadAnswer);
        }
        items.extend(values.iter().cloned());
        if let Some(link) = page.get("nextLink").and_then(Value::as_str).filter(|l| !l.is_empty()) {
            if !link.starts_with("https://management.azure.com/") {
                return Err(CollectError::BadAnswer);
            }
            next = Some(link.to_string());
        }
    }
    Ok(items)
}

/// An ARM list of one subscription; a failure is recorded as not checked and the sync goes on.
async fn listed(reader: &mut Reader<'_>, out: &mut Out, sub: &str, provider_type: &str, query: &str) -> Option<Vec<Value>> {
    let url = format!("{ARM}/subscriptions/{sub}/providers/{provider_type}?{query}");
    match arm_list(reader, url, out.max()).await {
        Ok(items) => Some(items),
        Err(code) => {
            out.not_checked(&format!("{provider_type} {sub}"), code);
            None
        }
    }
}

/// A lower-case ARM id (ids are case-insensitive and come back in mixed case).
fn arm_id(v: &Value, pointer: &str) -> Option<String> {
    v.pointer(pointer).and_then(Value::as_str).map(|s| clean(&s.to_ascii_lowercase())).filter(|s| !s.is_empty())
}

fn ids(v: &Value, pointer: &str) -> Vec<String> {
    v.pointer(pointer).and_then(Value::as_array).into_iter().flatten().filter_map(|x| arm_id(x, "/id")).collect()
}

/// An id safe to append to the ARM host (no query, fragment, escape or dot segment).
fn safe_arm_path(id: &str) -> bool {
    id.starts_with("/subscriptions/") && !id.contains("..") && id.chars().all(|c| c.is_ascii_alphanumeric() || "/-_.()".contains(c))
}

/// The resource an ip configuration id belongs to (NIC, load balancer…).
fn parent_of_ip_config(id: &str) -> String {
    ["/ipconfigurations/", "/frontendipconfigurations/"]
        .iter()
        .find_map(|m| id.find(m).map(|i| id[..i].to_string()))
        .unwrap_or_else(|| id.to_string())
}

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.contains(&item) {
        list.push(item);
    }
}

/// What a sync needs from one network interface.
#[derive(Default)]
struct Nic {
    vm: Option<String>,
    nsg: Option<String>,
    subnets: Vec<String>,
    private_ips: Vec<String>,
    public_ip_ids: Vec<String>,
}

fn nics_by_id(nics: &[Value]) -> HashMap<String, Nic> {
    let mut map = HashMap::new();
    for n in nics {
        let Some(id) = arm_id(n, "/id") else { continue };
        let mut nic = Nic { vm: arm_id(n, "/properties/virtualMachine/id"), nsg: arm_id(n, "/properties/networkSecurityGroup/id"), ..Nic::default() };
        for c in n.pointer("/properties/ipConfigurations").and_then(Value::as_array).into_iter().flatten() {
            nic.private_ips.extend(text(c, "/properties/privateIPAddress"));
            nic.public_ip_ids.extend(arm_id(c, "/properties/publicIPAddress/id"));
            nic.subnets.extend(arm_id(c, "/properties/subnet/id"));
        }
        map.insert(id, nic);
    }
    map
}

/// A single string property plus its plural array form.
fn strings(p: &Value, one: &str, many: &str) -> Vec<String> {
    let mut all: Vec<String> = p.get(one).and_then(Value::as_str).filter(|s| !s.is_empty()).map(|s| vec![s.to_string()]).unwrap_or_default();
    all.extend(p.get(many).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_string));
    all
}

/// Azure NSG rule → `RawRule` (None for port-less protocols other than ICMP, e.g. ESP/AH).
fn nsg_rule(rule: &Value, nsg: &str) -> Option<RawRule> {
    let p = rule.get("properties")?;
    let inbound = p.get("direction")?.as_str()?.eq_ignore_ascii_case("inbound");
    let allow = p.get("access")?.as_str()?.eq_ignore_ascii_case("allow");
    let protocol = match p.get("protocol")?.as_str()?.to_ascii_lowercase().as_str() {
        "tcp" => "tcp",
        "udp" => "udp",
        "icmp" => "icmp",
        "*" | "any" => "all",
        _ => return None,
    };
    let ports: Vec<(u16, u16)> = if protocol == "icmp" {
        vec![ALL_PORTS]
    } else {
        strings(p, "destinationPortRange", "destinationPortRanges").iter().filter_map(|r| port_range(r)).collect()
    };
    let (one, many, groups) = if inbound {
        ("sourceAddressPrefix", "sourceAddressPrefixes", "/sourceApplicationSecurityGroups")
    } else {
        ("destinationAddressPrefix", "destinationAddressPrefixes", "/destinationApplicationSecurityGroups")
    };
    let mut remotes: Vec<String> = strings(p, one, many).iter().map(|s| clean(&s.to_ascii_lowercase())).map(|s| if s == "any" { "*".into() } else { s }).collect();
    remotes.extend(ids(p, groups));
    let priority = p.get("priority").and_then(Value::as_i64)?;
    Some(RawRule { inbound, allow, priority, protocol, ports, remotes, network: nsg.to_string(), targets: Vec::new() })
}

/// "EncryptionAtRest…" (Azure managed disks are always encrypted at rest) → true; absent → null.
fn encryption_type(v: &Value) -> Value {
    match v.pointer("/properties/encryption/type").and_then(Value::as_str) {
        Some(t) => Value::Bool(t.starts_with("EncryptionAtRest")),
        None => Value::Null,
    }
}

fn location(v: &Value) -> String {
    text(v, "/location").unwrap_or_default()
}

fn name(v: &Value) -> String {
    text(v, "/name").unwrap_or_default()
}

/// One cheap identity call: token, then GET of each configured subscription (or the list when none).
pub async fn test(client: &Client, creds: &Credentials, config: &Value) -> Result<(), CollectError> {
    let s = settings(creds, config)?;
    let token = token(client, &s).await?;
    let mut reader = Reader::new(client, &token);
    if s.subscriptions.is_empty() {
        let found = arm_list(&mut reader, format!("{ARM}/subscriptions?api-version={SUBSCRIPTIONS_API}"), MAX_SUBSCRIPTIONS).await?;
        return if found.is_empty() { Err(CollectError::PermissionDenied) } else { Ok(()) };
    }
    for sub in &s.subscriptions {
        reader.get_json(&format!("{ARM}/subscriptions/{sub}?api-version={SUBSCRIPTIONS_API}")).await?;
    }
    Ok(())
}

/// Everything readable, normalised (`cloud::model`); missing permissions go to `not_checked`.
pub async fn collect(client: &Client, creds: &Credentials, config: &Value, caps: &Caps) -> Collection {
    let mut out = Out::new(caps);
    let s = match settings(creds, config) {
        Ok(s) => s,
        Err(code) => {
            out.not_checked("azure settings", code);
            return out.finish();
        }
    };
    let token = match token(client, &s).await {
        Ok(t) => t,
        Err(code) => {
            out.not_checked("login.microsoftonline.com token", code);
            return out.finish();
        }
    };
    let mut reader = Reader::new(client, &token);
    let subscriptions = if s.subscriptions.is_empty() {
        match arm_list(&mut reader, format!("{ARM}/subscriptions?api-version={SUBSCRIPTIONS_API}"), MAX_SUBSCRIPTIONS).await {
            Ok(found) => found.iter().filter_map(|v| text(v, "/subscriptionId")).map(|id| id.to_ascii_lowercase()).filter(|id| is_guid(id)).collect(),
            Err(code) => {
                out.not_checked("Microsoft.Resources/subscriptions", code);
                Vec::new()
            }
        }
    } else {
        s.subscriptions
    };
    for sub in &subscriptions {
        collect_network_and_vms(&mut reader, &mut out, sub).await;
        collect_disks_and_storage(&mut reader, &mut out, sub).await;
        collect_sql(&mut reader, &mut out, sub).await;
        collect_activity_log(&mut reader, &mut out, sub).await;
    }
    out.finish()
}

async fn collect_network_and_vms(reader: &mut Reader<'_>, out: &mut Out, sub: &str) {
    let network = format!("api-version={NETWORK_API}");
    let nics = listed(reader, out, sub, "Microsoft.Network/networkInterfaces", &network).await;
    let pips = listed(reader, out, sub, "Microsoft.Network/publicIPAddresses", &network).await;
    let nsgs = listed(reader, out, sub, "Microsoft.Network/networkSecurityGroups", &network).await;
    let vms = listed(reader, out, sub, "Microsoft.Compute/virtualMachines", &format!("api-version={COMPUTE_API}&statusOnly=true")).await;

    let nic_map = nics.as_deref().map(nics_by_id);
    // subnet id → NSG id, from the NSGs' own attachment lists
    let subnet_nsg: Option<HashMap<String, String>> = nsgs.as_ref().map(|list| {
        list.iter()
            .filter_map(|n| Some((arm_id(n, "/id")?, ids(n, "/properties/subnets"))))
            .flat_map(|(nsg, subnets)| subnets.into_iter().map(move |s| (s, nsg.clone())))
            .collect()
    });
    let pip_addr: Option<HashMap<String, Option<String>>> =
        pips.as_ref().map(|list| list.iter().filter_map(|p| Some((arm_id(p, "/id")?, text(p, "/properties/ipAddress")))).collect());
    let vm_of_nic = |nic: &str| nic_map.as_ref().and_then(|m| m.get(nic)).and_then(|n| n.vm.clone());

    for vm in vms.iter().flatten() {
        let Some(id) = arm_id(vm, "/id") else { continue };
        push_vm(out, vm, &id, nic_map.as_ref(), subnet_nsg.as_ref(), pip_addr.as_ref());
    }
    for p in pips.iter().flatten() {
        let Some(id) = arm_id(p, "/id") else { continue };
        let attached_to = arm_id(p, "/properties/ipConfiguration/id").map(|cfg| {
            let parent = parent_of_ip_config(&cfg);
            vm_of_nic(&parent).unwrap_or(parent)
        });
        let data = json!({"ip": opt(text(p, "/properties/ipAddress")), "attached_to": opt(attached_to)});
        out.push("public_ip", &id, &location(p), &name(p), data);
    }
    for n in nsgs.iter().flatten() {
        let Some(id) = arm_id(n, "/id") else { continue };
        let raw: Vec<RawRule> = ["/properties/securityRules", "/properties/defaultSecurityRules"]
            .iter()
            .flat_map(|ptr| n.pointer(ptr).and_then(Value::as_array).cloned().unwrap_or_default())
            .filter_map(|r| nsg_rule(&r, &id))
            .collect();
        let rules: Vec<Value> = raw.iter().flat_map(|r| effective_rules(r, &raw)).collect();
        let mut attached: Vec<String> = Vec::new();
        for nic in ids(n, "/properties/networkInterfaces") {
            push_unique(&mut attached, vm_of_nic(&nic).unwrap_or(nic));
        }
        attached.extend(ids(n, "/properties/subnets"));
        out.push("firewall", &id, &location(n), &name(n), json!({"rules": rules, "attached_to": attached}));
    }
}

/// One VM; IPs and firewalls are null when the NICs, public IPs or NSGs could not be read.
fn push_vm(
    out: &mut Out,
    vm: &Value,
    id: &str,
    nic_map: Option<&HashMap<String, Nic>>,
    subnet_nsg: Option<&HashMap<String, String>>,
    pip_addr: Option<&HashMap<String, Option<String>>>,
) {
    let attached: Option<Vec<&Nic>> = nic_map.map(|m| ids(vm, "/properties/networkProfile/networkInterfaces").iter().filter_map(|n| m.get(n)).collect());
    let private_ips = attached.as_ref().map(|list| list.iter().flat_map(|n| n.private_ips.clone()).collect::<Vec<_>>());
    let public_ips = attached.as_ref().zip(pip_addr).map(|(list, addr)| {
        list.iter().flat_map(|n| n.public_ip_ids.iter()).filter_map(|p| addr.get(p).cloned().flatten()).collect::<Vec<_>>()
    });
    let firewall_ids = attached.as_ref().zip(subnet_nsg).map(|(list, subnets)| {
        let mut found: Vec<String> = Vec::new();
        for n in list {
            for f in n.nsg.iter().chain(n.subnets.iter().filter_map(|s| subnets.get(s))) {
                push_unique(&mut found, f.clone());
            }
        }
        found
    });
    let state = vm
        .pointer("/properties/instanceView/statuses")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|s| s.get("code").and_then(Value::as_str))
        .find_map(|c| c.strip_prefix("PowerState/").map(clean));
    let image = match vm.pointer("/properties/storageProfile/imageReference") {
        Some(r) if r.get("offer").is_some() => {
            let part = |k: &str| r.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
            Some(clean(&format!("{}:{}:{}:{}", part("publisher"), part("offer"), part("sku"), part("version"))))
        }
        Some(r) => arm_id(r, "/id").and_then(|i| i.rsplit('/').next().map(str::to_string)),
        None => None,
    };
    let data = json!({
        "state": opt(state),
        "instance_type": opt(text(vm, "/properties/hardwareProfile/vmSize")),
        "image": opt(image),
        "os": opt(text(vm, "/properties/storageProfile/osDisk/osType").map(|o| o.to_ascii_lowercase())),
        "public_ips": list_or_null(public_ips),
        "private_ips": list_or_null(private_ips),
        "hostname": opt(text(vm, "/properties/osProfile/computerName")),
        "firewall_ids": list_or_null(firewall_ids),
    });
    out.push("vm", id, &location(vm), &name(vm), data);
}

async fn collect_disks_and_storage(reader: &mut Reader<'_>, out: &mut Out, sub: &str) {
    let disks_query = format!("api-version={DISKS_API}");
    for d in listed(reader, out, sub, "Microsoft.Compute/disks", &disks_query).await.iter().flatten() {
        let Some(id) = arm_id(d, "/id") else { continue };
        let data = json!({
            "encrypted": encryption_type(d),
            "attached_to": opt(arm_id(d, "/managedBy")),
            "size_gb": d.pointer("/properties/diskSizeGB").and_then(Value::as_i64),
        });
        out.push("disk", &id, &location(d), &name(d), data);
    }
    for s in listed(reader, out, sub, "Microsoft.Compute/snapshots", &disks_query).await.iter().flatten() {
        let Some(id) = arm_id(s, "/id") else { continue };
        // Azure cannot share a snapshot with everyone; the closest is a live SAS export reachable from
        // any network (whoever holds the URL can download the snapshot).
        let public = s.pointer("/properties/diskState").and_then(Value::as_str).map(|state| {
            let policy = s.pointer("/properties/networkAccessPolicy").and_then(Value::as_str).unwrap_or("AllowAll");
            let network = s.pointer("/properties/publicNetworkAccess").and_then(Value::as_str).unwrap_or("Enabled");
            state.starts_with("ActiveSAS") && policy == "AllowAll" && network != "Disabled"
        });
        out.push("snapshot", &id, &location(s), &name(s), json!({"encrypted": encryption_type(s), "public": public}));
    }
    let storage_query = format!("api-version={STORAGE_API}");
    for a in listed(reader, out, sub, "Microsoft.Storage/storageAccounts", &storage_query).await.iter().flatten() {
        let Some(id) = arm_id(a, "/id") else { continue };
        // allowBlobPublicAccess lets containers be made anonymous; absent (old accounts) → not readable
        let data = json!({
            "public": a.pointer("/properties/allowBlobPublicAccess").and_then(Value::as_bool),
            "encrypted": a.pointer("/properties/encryption/services/blob/enabled").and_then(Value::as_bool),
        });
        out.push("bucket", &id, &location(a), &name(a), data);
    }
}

/// An SQL firewall range as text; the whole IPv4 space is "0.0.0.0/0", 0.0.0.0–0.0.0.0 is Azure's
/// "allow Azure services" switch.
fn sql_range(start: &str, end: &str) -> String {
    match (start, end) {
        ("0.0.0.0", "255.255.255.255") => "0.0.0.0/0".to_string(),
        ("0.0.0.0", "0.0.0.0") => "azure-services".to_string(),
        (a, b) if a == b => clean(a),
        (a, b) => clean(&format!("{a}-{b}")),
    }
}

async fn collect_sql(reader: &mut Reader<'_>, out: &mut Out, sub: &str) {
    let servers = listed(reader, out, sub, "Microsoft.Sql/servers", &format!("api-version={SQL_API}")).await;
    for s in servers.iter().flatten() {
        let Some(id) = arm_id(s, "/id") else { continue };
        let closed = s.pointer("/properties/publicNetworkAccess").and_then(Value::as_str) == Some("Disabled");
        let networks: Option<Vec<String>> = if closed {
            // the firewall rules do not apply while public network access is disabled
            Some(Vec::new())
        } else if safe_arm_path(&id) {
            match arm_list(reader, format!("{ARM}{id}/firewallRules?api-version={SQL_API}"), out.max()).await {
                Ok(rules) => Some(
                    rules
                        .iter()
                        .filter_map(|r| Some(sql_range(r.pointer("/properties/startIpAddress")?.as_str()?, r.pointer("/properties/endIpAddress")?.as_str()?)))
                        .collect(),
                ),
                Err(code) => {
                    out.not_checked(&format!("Microsoft.Sql/servers/firewallRules {sub}"), code);
                    None
                }
            }
        } else {
            None
        };
        let public = if closed { Some(false) } else { networks.as_ref().map(|n| n.iter().any(|r| r == "0.0.0.0/0")) };
        let data = json!({
            "engine": "azure-sql",
            "public": public,
            // transparent data encryption is set per database and not read here
            "encrypted": Value::Null,
            "authorized_networks": list_or_null(networks),
        });
        out.push("database", &id, &location(s), &name(s), data);
    }
}

/// The subscription activity log counts as an audit log when a diagnostic setting exports its
/// administrative or security categories (the built-in 90-day log cannot be kept longer or protected).
async fn collect_activity_log(reader: &mut Reader<'_>, out: &mut Out, sub: &str) {
    let url = format!("{ARM}/subscriptions/{sub}/providers/Microsoft.Insights/diagnosticSettings?api-version={DIAGNOSTICS_API}");
    let settings = match arm_list(reader, url, out.max()).await {
        Ok(s) => s,
        Err(code) => {
            out.not_checked(&format!("Microsoft.Insights/diagnosticSettings {sub}"), code);
            return;
        }
    };
    let enabled = settings.iter().flat_map(|s| s.pointer("/properties/logs").and_then(Value::as_array).cloned().unwrap_or_default()).any(|l| {
        let on = l.get("enabled").and_then(Value::as_bool) == Some(true);
        let category = l.get("category").or_else(|| l.get("categoryGroup")).and_then(Value::as_str).unwrap_or_default().to_ascii_lowercase();
        on && AUDIT_CATEGORIES.contains(&category.as_str())
    });
    let data = json!({"enabled": enabled, "all_regions": if enabled { Value::Bool(true) } else { Value::Null }});
    out.push("audit_log", &format!("/subscriptions/{sub}/activitylog"), "global", &format!("activity log {sub}"), data);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(allow: bool, priority: i64, protocol: &'static str, ports: &[(u16, u16)], remotes: &[&str]) -> RawRule {
        RawRule {
            inbound: true,
            allow,
            priority,
            protocol,
            ports: ports.to_vec(),
            remotes: remotes.iter().map(|s| s.to_string()).collect(),
            network: "n".into(),
            targets: Vec::new(),
        }
    }

    #[test]
    fn port_ranges() {
        assert_eq!(port_range("22"), Some((22, 22)));
        assert_eq!(port_range("1000-2000"), Some((1000, 2000)));
        assert_eq!(port_range("*"), Some(ALL_PORTS));
        assert_eq!(port_range("2000-1000"), None);
        assert_eq!(port_range("x"), None);
        assert_eq!(subtract((0, 65535), (22, 22)), vec![(0, 21), (23, 65535)]);
        assert_eq!(subtract((22, 22), (0, 65535)), Vec::<(u16, u16)>::new());
        assert_eq!(subtract((10, 20), (30, 40)), vec![(10, 20)]);
    }

    #[test]
    fn earlier_deny_shadows_only_what_it_fully_covers() {
        let allow = rule(true, 300, "tcp", &[(20, 25)], &["*"]);
        let deny22 = rule(false, 100, "tcp", &[(22, 22)], &["*"]);
        let later_deny = rule(false, 400, "tcp", &[(20, 25)], &["*"]);
        let narrow_deny = rule(false, 100, "tcp", &[(20, 25)], &["10.0.0.0/8"]);
        let all = vec![allow.clone(), deny22, later_deny, narrow_deny];
        let rules = effective_rules(&allow, &all);
        let ports: Vec<(i64, i64)> = rules.iter().map(|r| (r["port_from"].as_i64().unwrap(), r["port_to"].as_i64().unwrap())).collect();
        assert_eq!(ports, vec![(20, 21), (23, 25)]);
        assert_eq!(rules[0]["sources"], json!(["0.0.0.0/0", "::/0"]));
        // a deny from 0.0.0.0/0 covers an allow from one IPv4 network, not an IPv6 one
        let v4 = rule(true, 300, "tcp", &[(22, 22)], &["203.0.113.0/24"]);
        let v6 = rule(true, 300, "tcp", &[(22, 22)], &["2001:db8::/32"]);
        let deny_v4 = rule(false, 100, "all", &[ALL_PORTS], &["0.0.0.0/0"]);
        assert!(effective_rules(&v4, std::slice::from_ref(&deny_v4)).is_empty());
        assert_eq!(effective_rules(&v6, &[deny_v4]).len(), 1);
        // an allow for every protocol is not cut by a tcp deny; a deny never yields rules
        let any = rule(true, 300, "all", &[ALL_PORTS], &["*"]);
        assert_eq!(effective_rules(&any, &[rule(false, 100, "tcp", &[ALL_PORTS], &["*"])]).len(), 1);
        assert!(effective_rules(&rule(false, 1, "tcp", &[(22, 22)], &["*"]), &[]).is_empty());
    }

    #[test]
    fn settings_are_validated() {
        let creds: Credentials = serde_json::from_value(json!({"client_secret": "s"})).unwrap();
        let good = json!({"tenant_id": "contoso.onmicrosoft.com", "client_id": "00000000-0000-0000-0000-000000000001", "subscription_ids": []});
        assert!(settings(&creds, &good).is_ok());
        for bad in [
            json!({"tenant_id": "../evil", "client_id": "00000000-0000-0000-0000-000000000001"}),
            json!({"tenant_id": "t", "client_id": "nope"}),
            json!({"tenant_id": "t", "client_id": "00000000-0000-0000-0000-000000000001", "subscription_ids": ["x/../y"]}),
            json!({"tenant_id": "t", "client_id": "00000000-0000-0000-0000-000000000001", "subscription_ids": "all"}),
        ] {
            assert_eq!(settings(&creds, &bad).err(), Some(CollectError::InvalidInput));
        }
        assert_eq!(settings(&Credentials::new(), &good).err(), Some(CollectError::InvalidInput));
    }

    #[test]
    fn paths_and_ranges() {
        assert!(safe_arm_path("/subscriptions/x/resourcegroups/rg(1)/providers/microsoft.sql/servers/s"));
        assert!(!safe_arm_path("/subscriptions/x/../y"));
        assert!(!safe_arm_path("/subscriptions/x/y?z"));
        assert_eq!(sql_range("0.0.0.0", "255.255.255.255"), "0.0.0.0/0");
        assert_eq!(sql_range("0.0.0.0", "0.0.0.0"), "azure-services");
        assert_eq!(sql_range("203.0.113.5", "203.0.113.5"), "203.0.113.5");
        assert_eq!(parent_of_ip_config("/subscriptions/s/x/networkinterfaces/n/ipconfigurations/c"), "/subscriptions/s/x/networkinterfaces/n");
    }
}
