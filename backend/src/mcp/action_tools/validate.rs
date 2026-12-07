// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The arguments of the action tools, checked before anything is written. Every value that goes
//! into an entry's `details` is one Omnia parsed or looked up itself (an IPv4 address, an integer
//! id, a subnet of the saved list, a catalogue measure); the agent's free text never does, except
//! its reason under `details.mcp`.

use super::{refused, Proposal};
use crate::context::AppContext;
use crate::mcp::registry::ToolError;
use crate::quarantine_proposal;
use crate::scan_subnets;
use crate::shield::{self, proposals::kind_str, protections, rules, MeasureKind};
use serde_json::{json, Map, Value};

/// One action tool: its name, the `automation_log` action (the handler run on confirm) and the
/// arguments it takes.
pub(super) struct Kind {
    pub tool: &'static str,
    pub action: &'static str,
    pub args: &'static [&'static str],
}

pub(super) const KINDS: [Kind; 6] = [
    Kind { tool: "request_lan_scan", action: "mcp_lan_scan", args: &["subnet", "reason"] },
    Kind { tool: "request_quarantine_device", action: "mcp_quarantine_device", args: &["ip", "reason"] },
    Kind { tool: "request_release_device", action: "mcp_release_device", args: &["ip", "reason"] },
    // the handlers of today's proposals, where their payload fits
    Kind { tool: "request_wake_device", action: "wake_device", args: &["ip", "reason"] },
    Kind { tool: "request_block_port", action: "shield_block_port", args: &["asset_kind", "asset_id", "cve", "measure_id", "reason"] },
    Kind { tool: "request_threat_status", action: "mcp_threat_status", args: &["threat_id", "status", "reason"] },
];

/// The statuses a threat may be moved to; `dismissed` is what the Threat centre calls
/// acknowledging an alert.
pub(crate) const THREAT_STATUSES: [&str; 2] = ["dismissed", "resolved"];
/// The threat statuses a request may change.
pub(crate) const OPEN_THREAT_STATUSES: [&str; 2] = ["active", "isolated"];
pub(super) const ASSET_KINDS: [&str; 2] = ["agent", "snmp"];
const MAX_CVE_CHARS: usize = 20;
const MAX_MEASURE_CHARS: usize = 64;
const MAX_IP_CHARS: usize = 15;

pub(super) fn kind(tool: &str) -> Option<&'static Kind> {
    KINDS.iter().find(|kind| kind.tool == tool)
}

/// The tool that writes entries with this `action`.
pub(super) fn tool_of_action(action: &str) -> Option<&'static str> {
    KINDS.iter().find(|kind| kind.action == action).map(|kind| kind.tool)
}

fn invalid(text: impl Into<String>) -> ToolError {
    ToolError::InvalidArgs(text.into())
}

fn internal(e: sqlx::Error) -> ToolError {
    super::internal("validation", e)
}

/// The arguments of a call: an object (or nothing) holding only the keys the tool takes. Errors
/// name the argument, never its value.
pub(super) struct Args<'a>(Option<&'a Map<String, Value>>);

impl<'a> Args<'a> {
    pub fn new(value: &'a Value, allowed: &[&str]) -> Result<Self, ToolError> {
        let map = match value {
            Value::Null => return Ok(Self(None)),
            Value::Object(map) => map,
            _ => return Err(invalid("arguments must be an object")),
        };
        if let Some(unknown) = map.keys().find(|k| !allowed.contains(&k.as_str())) {
            // the key is the agent's text: say only how long it is
            return Err(invalid(format!("unknown argument ({} characters)", unknown.chars().count().min(64))));
        }
        Ok(Self(Some(map)))
    }

    fn get(&self, key: &str) -> Option<&'a Value> {
        self.0.and_then(|map| map.get(key)).filter(|v| !v.is_null())
    }

    pub fn opt_str(&self, key: &str) -> Result<Option<&'a str>, ToolError> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => v.as_str().map(Some).ok_or_else(|| invalid(format!("{key} must be a string"))),
        }
    }

    pub fn str(&self, key: &str) -> Result<&'a str, ToolError> {
        self.opt_str(key)?.ok_or_else(|| invalid(format!("{key} is required")))
    }

    pub fn opt_int(&self, key: &str) -> Result<Option<i64>, ToolError> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => v.as_i64().map(Some).ok_or_else(|| invalid(format!("{key} must be an integer"))),
        }
    }

    pub fn int(&self, key: &str) -> Result<i64, ToolError> {
        self.opt_int(key)?.ok_or_else(|| invalid(format!("{key} is required")))
    }

    /// A required id: an integer of at least 1.
    pub fn id(&self, key: &str) -> Result<i64, ToolError> {
        Some(self.int(key)?).filter(|id| *id >= 1).ok_or_else(|| invalid(format!("{key} must be at least 1")))
    }
}

/// One device address: a plain IPv4 address, not unspecified, loopback, broadcast or multicast.
pub(super) fn device_ip(args: &Args<'_>) -> Result<String, ToolError> {
    let raw = args.str("ip")?;
    if raw.chars().count() > MAX_IP_CHARS + 2 {
        return Err(invalid("ip must be one IPv4 address"));
    }
    rules::target_ip(raw).map(|ip| ip.to_string()).ok_or_else(|| invalid("ip must be one IPv4 address"))
}

pub(super) async fn proposal(ctx: &AppContext, kind: &Kind, args: &Args<'_>) -> Result<Proposal, ToolError> {
    match kind.tool {
        "request_lan_scan" => lan_scan(ctx, kind, args).await,
        "request_quarantine_device" => quarantine(ctx, kind, args).await,
        "request_release_device" => release(ctx, kind, args).await,
        "request_wake_device" => wake(ctx, kind, args).await,
        "request_block_port" => block_port(ctx, kind, args).await,
        "request_threat_status" => threat_status(ctx, kind, args).await,
        _ => Err(ToolError::Internal),
    }
}

fn proposal_of(kind: &Kind, target: String, details: Value) -> Proposal {
    let details = match details {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    Proposal { action: kind.action, target, details }
}

/// Whether `cidr` is one of the subnets saved in Omnia's scan list.
pub(super) async fn configured_subnet(ctx: &AppContext, cidr: &scan_subnets::Cidr) -> bool {
    scan_subnets::load(ctx).await.blocks.contains(cidr)
}

async fn lan_scan(ctx: &AppContext, kind: &Kind, args: &Args<'_>) -> Result<Proposal, ToolError> {
    let cidr = scan_subnets::parse_cidr(args.str("subnet")?).map_err(|_| invalid("subnet must be an IPv4 subnet such as 10.0.4.0/24"))?;
    if !configured_subnet(ctx, &cidr).await {
        return Err(refused("subnet_not_configured", "Only a subnet listed in Omnia's scan subnets can be scanned."));
    }
    let subnet = cidr.to_string();
    Ok(proposal_of(kind, subnet.clone(), json!({ "subnet": subnet, "hosts": cidr.host_count() })))
}

/// The registered devices at `ip`, oldest first: (id, MAC as registered).
async fn registered(ctx: &AppContext, ip: &str) -> Result<Vec<(i64, Option<String>)>, ToolError> {
    sqlx::query_as("SELECT ID, MAC_Address FROM Asset_Hardware WHERE IP_Address = ? ORDER BY ID")
        .bind(ip)
        .fetch_all(&ctx.pool)
        .await
        .map_err(internal)
}

async fn first_registered(ctx: &AppContext, ip: &str) -> Result<i64, ToolError> {
    registered(ctx, ip)
        .await?
        .first()
        .map(|(id, _)| *id)
        .ok_or_else(|| refused("device_not_registered", "No registered device has this IP address."))
}

/// Why `ip` must not be isolated, as a refusal code: this server, a sensitive (medical or
/// industrial) network, then today's quarantine refusals (protected node, default gateway,
/// safe-list, already quarantined). Checked again by the handler on confirm.
pub(super) async fn quarantine_refusal(ctx: &AppContext, ip: &str) -> Result<Option<&'static str>, sqlx::Error> {
    if ctx.threats.host_identity().await.local_ips.contains(ip) {
        return Ok(Some("this_server"));
    }
    if crate::sensitive_networks::is_sensitive_ip(&ctx.pool, ip).await {
        return Ok(Some("sensitive_network"));
    }
    Ok(match quarantine_proposal::refusal(ctx, ip).await? {
        Some("already quarantined") => Some("already_quarantined"),
        Some(_) => Some("protected_target"),
        None => None,
    })
}

fn quarantine_message(code: &str) -> &'static str {
    match code {
        "this_server" => "Omnia's own server cannot be isolated.",
        "sensitive_network" => "Inside a medical or industrial network Omnia never isolates on request: a person decides in Omnia.",
        "already_quarantined" => "The device is already quarantined.",
        _ => "The device is protected (default gateway, critical node or safe-list) and cannot be isolated.",
    }
}

async fn quarantine(ctx: &AppContext, kind: &Kind, args: &Args<'_>) -> Result<Proposal, ToolError> {
    let ip = device_ip(args)?;
    let asset_id = first_registered(ctx, &ip).await?;
    if let Some(code) = quarantine_refusal(ctx, &ip).await.map_err(internal)? {
        return Err(refused(code, quarantine_message(code)));
    }
    Ok(proposal_of(kind, ip.clone(), json!({ "asset_id": asset_id, "ip": ip })))
}

/// Whether a `Quarantined_Devices` row holds `ip`.
pub(super) async fn is_quarantined(ctx: &AppContext, ip: &str) -> Result<bool, sqlx::Error> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM Quarantined_Devices WHERE ip_address = ? OR mac_address = ?")
        .bind(ip)
        .bind(format!("IP-{ip}"))
        .fetch_one(&ctx.pool)
        .await?;
    Ok(n > 0)
}

async fn release(ctx: &AppContext, kind: &Kind, args: &Args<'_>) -> Result<Proposal, ToolError> {
    let ip = device_ip(args)?;
    let asset_id = first_registered(ctx, &ip).await?;
    if !is_quarantined(ctx, &ip).await.map_err(internal)? {
        return Err(refused("not_quarantined", "The device is not quarantined."));
    }
    Ok(proposal_of(kind, ip.clone(), json!({ "asset_id": asset_id, "ip": ip })))
}

async fn wake(ctx: &AppContext, kind: &Kind, args: &Args<'_>) -> Result<Proposal, ToolError> {
    let ip = device_ip(args)?;
    let devices = registered(ctx, &ip).await?;
    if devices.is_empty() {
        return Err(refused("device_not_registered", "No registered device has this IP address."));
    }
    // the packet goes to the first valid MAC registered at the address (`wake_device` checks it again)
    let Some((asset_id, mac)) = devices.iter().find_map(|(id, mac)| mac.as_deref().and_then(crate::anomaly_incident::valid_mac).map(|mac| (*id, mac))) else {
        return Err(refused("no_valid_mac", "The device registered at this address has no valid MAC address."));
    };
    if crate::sensitive_networks::is_sensitive_ip(&ctx.pool, &ip).await {
        return Err(refused("sensitive_network", "Omnia sends no Wake-on-LAN inside a medical or industrial network."));
    }
    Ok(proposal_of(kind, ip.clone(), json!({ "asset_id": asset_id, "ip": ip, "mac": mac })))
}

/// The checks of `shield::autopilot`: a finding Omnia knows, a `block_port` measure of the
/// catalogue with ports, the device's address, no protection yet. An exploited (KEV) or
/// reachable finding is not required: a person decides, and sees both in the entry.
async fn block_port(ctx: &AppContext, kind: &Kind, args: &Args<'_>) -> Result<Proposal, ToolError> {
    let asset_kind = args.str("asset_kind")?;
    if !ASSET_KINDS.contains(&asset_kind) {
        return Err(invalid("asset_kind must be agent or snmp"));
    }
    let asset_id = args.id("asset_id")?;
    let cve = args.str("cve")?;
    let measure_id = args.str("measure_id")?;
    if cve.chars().count() > MAX_CVE_CHARS || measure_id.chars().count() > MAX_MEASURE_CHARS {
        return Err(invalid("cve or measure_id is too long"));
    }
    let candidates = shield::candidates(&ctx.pool, &crate::scope::Scope::unrestricted(), ctx.settings.lite).await.map_err(internal)?;
    let Some(c) = candidates.into_iter().find(|c| c.asset_kind == asset_kind && c.asset_id == asset_id && c.cve.eq_ignore_ascii_case(cve)) else {
        return Err(refused("finding_not_found", "Omnia has no open finding for this asset and CVE."));
    };
    let Some(measure) = c.measures.iter().find(|m| m.id == measure_id) else {
        return Err(refused("measure_not_found", "Omnia Shield has no such measure for this finding."));
    };
    if measure.kind != MeasureKind::BlockPort || measure.ports.is_empty() {
        return Err(refused("not_block_port", "Only a block_port measure with ports can be requested."));
    }
    let Some(ip) = c.ip.as_deref().and_then(rules::target_ip) else {
        return Err(refused("device_ip_unknown", "Omnia does not know a usable address of this device."));
    };
    if protections::current_for(&ctx.pool, &c.asset_kind, c.asset_id, &c.cve).await.map_err(internal)?.is_some() {
        return Err(refused("protection_exists", "This finding already has an Omnia Shield protection."));
    }
    let target = format!("{}:{}:{}:{}", c.asset_kind, c.asset_id, c.cve, measure.id);
    let ports: Vec<Value> = measure.ports.iter().map(|(p, port)| json!([p, port])).collect();
    let details = json!({
        "asset_kind": c.asset_kind, "asset_id": c.asset_id, "cve": c.cve, "measure_id": measure.id,
        "measure_kind": kind_str(measure.kind), "ip": ip.to_string(), "ports": ports, "kev": c.kev, "reachable": c.reachable,
    });
    Ok(proposal_of(kind, target, details))
}

/// The status of threat `id`, if it exists.
pub(super) async fn threat_status_of(ctx: &AppContext, id: i64) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT COALESCE(status, '') FROM Network_Threats WHERE id = ?").bind(id).fetch_optional(&ctx.pool).await
}

async fn threat_status(ctx: &AppContext, kind: &Kind, args: &Args<'_>) -> Result<Proposal, ToolError> {
    let threat_id = args.id("threat_id")?;
    let requested = args.str("status")?;
    let Some(status) = THREAT_STATUSES.iter().copied().find(|s| *s == requested) else {
        return Err(invalid("status must be dismissed or resolved"));
    };
    let Some(current) = threat_status_of(ctx, threat_id).await.map_err(internal)? else {
        return Err(ToolError::NotFound);
    };
    if !OPEN_THREAT_STATUSES.contains(&current.as_str()) {
        return Err(refused("threat_closed", "Only an active or isolated threat can be changed."));
    }
    Ok(proposal_of(kind, format!("threat:{threat_id}:{status}"), json!({ "threat_id": threat_id, "status": status })))
}
