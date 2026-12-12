// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B: the read tools. Each reads the tables behind an existing REST route and needs the level
//! that route needs (every one of them is a `Read` route, except `list_endpoint_agents`: the endpoint
//! agent registry is Admin-only on REST; the Admin-only data — Agent Shield, cloud, IoT advice,
//! users, notification channels — has no read tool at all).
//!
//! What never leaves: passwords, tokens, keys, SNMP communities, cloud credentials, 2FA and
//! session data, user accounts, the audit chain. The queries name their columns one by one and
//! read none of those tables; `strip_secret_keys` drops any key named like a secret on top.
//! A token sees every location (it is not tied to a user's site), as `docs/MCP.md` says.
//! Every answer then passes `sanitize::clean` (part A calls it).

#[path = "read/args.rs"]
mod args;
#[path = "read/assets.rs"]
mod assets;
#[path = "read/db.rs"]
mod db;
#[path = "read/devices.rs"]
mod devices;
#[path = "read/endpoint_logs.rs"]
mod endpoint_logs;
#[path = "read/endpoints.rs"]
mod endpoints;
#[path = "read/org.rs"]
mod org;
#[path = "read/security.rs"]
mod security;

pub use self::org::MAX_REPORT_CHARS;

use self::args::{param, schema, Args, Kind, Param};
use super::registry::{Caller, ToolDef, ToolError, ToolResult};
use crate::access_control::Level;
use crate::context::AppContext;
use serde_json::Value;
use sqlx::SqlitePool;

const NONE: [Param; 0] = [];
const LIST_DEVICES: [Param; 3] = [
    param("department", Kind::Text(80), "Only devices of this department (exact name, any case)."),
    param("status", Kind::Choice(&["online", "offline"]), "Only online or only offline devices."),
    param("search", Kind::Text(64), "Text found in the name, address, MAC or device type."),
];
const GET_DEVICE: [Param; 3] = [
    param("id", Kind::Int(1, i64::MAX), "The inventory id of the device."),
    param("mac", Kind::Text(17), "The MAC address (AA:BB:CC:DD:EE:FF)."),
    param("ip", Kind::Text(45), "The IP address."),
];
const LIST_THREATS: [Param; 4] = [
    param("status", Kind::Choice(&security::THREAT_STATUSES), "active (default), isolated, resolved, dismissed or any."),
    param("severity", Kind::Choice(&security::SEVERITIES), "Only threats of this severity."),
    param("type", Kind::Text(64), "Only threats of this type, for example PORT_SCAN."),
    param("ip", Kind::Text(45), "Only threats from this source address."),
];
const BY_ID: [Param; 1] = [param("id", Kind::Int(1, i64::MAX), "The id.")];
const LIST_VULNS: [Param; 4] = [
    param("severity", Kind::Choice(&security::SEVERITIES), "Only findings of this severity."),
    param("kev", Kind::Bool, "true: only CVEs in the CISA Known Exploited Vulnerabilities list."),
    param("asset_kind", Kind::Choice(&security::ASSET_KINDS), "agent (endpoint agents), snmp, iot, ot or biomed."),
    param("cve_id", Kind::Text(32), "Only findings of this CVE."),
];
const GET_VULN: [Param; 1] = [param("cve_id", Kind::Text(32), "The CVE id, for example CVE-2024-3400.")];
const NETWORK: [Param; 1] = [param("disconnections", Kind::Int(0, devices::MAX_DISCONNECTIONS), "Recent disconnections to list, 0-100 (default 20).")];
const LIST_IOT: [Param; 2] = [
    param("category", Kind::Choice(&crate::iot::CATEGORIES), "Only devices the classifier put in this category."),
    param("iot_only", Kind::Bool, "true: only devices counted as IoT."),
];
const LIST_OT: [Param; 2] = [
    param("role", Kind::Choice(&["device", "client"]), "device: PLCs, HMIs and drives; client: hosts that talk to them."),
    param("search", Kind::Text(64), "Text found in the address, name, brand or model."),
];
const LIST_BIOMED: [Param; 2] = [
    param("status", Kind::Choice(&crate::biomed::db::STATUSES), "active, maintenance or retired."),
    param("search", Kind::Text(64), "Text found in the name, vendor, model or codes."),
];
const AGENT_FILTER: [Param; 1] = [param("agent_id", Kind::Int(1, i64::MAX), "Only the rows of this endpoint agent (its id from list_endpoint_agents).")];
const GET_AGENT: [Param; 1] = [param("id", Kind::Int(1, i64::MAX), "The id of the endpoint agent, from list_endpoint_agents.")];
const LIST_REPORTS: [Param; 1] = [param("kind", Kind::Choice(&org::REPORT_KINDS), "morning (morning summary) or weekly (weekly report).")];
const LIST_LOG: [Param; 2] = [
    param("status", Kind::Choice(&crate::automation_log::STATUSES), "Only entries in this state."),
    param("activity", Kind::Text(64), "Only entries of this activity, for example device_quarantine."),
];

/// The parameters of a tool, its required names and whether it pages.
fn params_of(name: &str) -> (&'static [Param], &'static [&'static str], bool) {
    match name {
        "list_devices" => (&LIST_DEVICES, &[], true),
        "get_device" => (&GET_DEVICE, &[], false),
        "list_threats" => (&LIST_THREATS, &[], true),
        "get_threat" | "get_report" => (&BY_ID, &["id"], false),
        "list_vulnerabilities" => (&LIST_VULNS, &[], true),
        "get_vulnerability" => (&GET_VULN, &["cve_id"], false),
        "network_status" => (&NETWORK, &[], false),
        "list_iot_devices" => (&LIST_IOT, &[], true),
        "list_ot_assets" => (&LIST_OT, &[], true),
        "list_biomedical_assets" => (&LIST_BIOMED, &[], true),
        "list_endpoint_agents" => (&NONE, &[], true),
        "get_endpoint_agent" => (&GET_AGENT, &["id"], false),
        "list_fim_changes" | "list_endpoint_events" => (&AGENT_FILTER, &[], true),
        "list_reports" => (&LIST_REPORTS, &[], true),
        "list_scan_history" => (&NONE, &[], true),
        "list_automation_log" => (&LIST_LOG, &[], true),
        _ => (&NONE, &[], false),
    }
}

macro_rules! read_tool {
    ($name:literal, $group:literal, $description:literal) => {
        ToolDef {
            name: $name,
            group: $group,
            min_level: Level::Read,
            action: false,
            description: $description,
            input_schema: || {
                let (params, required, paged) = params_of($name);
                schema(params, required, paged)
            },
        }
    };
}

/// Like `read_tool!`, for a read the REST route only answers to an Administrator.
macro_rules! admin_read_tool {
    ($name:literal, $group:literal, $description:literal) => {
        ToolDef {
            name: $name,
            group: $group,
            min_level: Level::Admin,
            action: false,
            description: $description,
            input_schema: || {
                let (params, required, paged) = params_of($name);
                schema(params, required, paged)
            },
        }
    };
}

static TOOLS: [ToolDef; 20] = [
    read_tool!("omnia_overview", "reports", "A summary of Omnia: devices online and offline, open threats by severity, open vulnerabilities, requests waiting for a person's approval and the time of the last network scan."),
    read_tool!("list_devices", "devices", "Pages through the hardware inventory: each device with its status, department and room, the classifier's label and kind, and its counts of open threats and vulnerabilities."),
    read_tool!("get_device", "devices", "One device of the hardware inventory by id, MAC or IP, with its service checks, latency, disconnections and notes."),
    read_tool!("list_threats", "threats", "Pages through the Threat centre, newest first (active threats unless a status is given), with the MITRE ATT&CK technique of each type."),
    read_tool!("get_threat", "threats", "One threat of the Threat centre by id, with its details."),
    read_tool!("list_vulnerabilities", "vulnerabilities", "Pages through the vulnerability findings (CVE, severity, CVSS, KEV, the asset, the CISA ICS advisory ids), known-exploited and most severe first."),
    read_tool!("get_vulnerability", "vulnerabilities", "One CVE: its record, its CISA KEV entry, its CISA ICS advisories and the assets it was found on."),
    read_tool!("network_status", "network", "The network monitor: how many inventory devices are up and down, which are down, and the recent disconnections."),
    read_tool!("list_iot_devices", "devices", "Pages through the devices Omnia IoT classified: category, kind, vendor, model, firmware, open ports, exposure and finding counts."),
    read_tool!("list_ot_assets", "devices", "Pages through the OT inventory (PLCs, HMIs, drives and the hosts that talk to them) with protocols, firmware and finding counts."),
    read_tool!("list_biomedical_assets", "devices", "Pages through the biomedical products: location, status, vendor, model, firmware, communication module, linked device and finding counts."),
    read_tool!("get_structure", "structure", "The structure of the organisation: hospital areas, departments with their rooms, and places (sites) with their rooms (label = building · floor, department)."),
    read_tool!("list_reports", "reports", "Pages through the stored morning summaries and weekly reports (id, kind, period, language), newest first."),
    read_tool!("get_report", "reports", "One stored morning summary or weekly report by id, as text."),
    read_tool!("list_scan_history", "network", "Pages through the network scans, newest first: subnet, mode, trigger, hosts found, new and registered hosts, duration."),
    admin_read_tool!("list_endpoint_agents", "endpoints", "Pages through the endpoint agents (the omnia-agent programs on PCs and servers), by hostname: id, hostname, OS, agent version, enrolment and last contact times, connection (online, stale or offline), revoked, and the counts of warning and critical posture checks."),
    read_tool!("get_endpoint_agent", "endpoints", "One endpoint agent by id: its latest status sample (CPU, memory, disks, services), the samples of the last 24 hours with the gaps between them, the reboots seen, its posture checks, an inventory summary (OS, hardware, number of packages) and its file-integrity watch list with the number of baseline files."),
    read_tool!("list_fim_changes", "endpoints", "Pages through the file-integrity changes the endpoint agents reported (files added, changed or removed, with the path), newest first; optionally only one agent's."),
    read_tool!("list_endpoint_events", "endpoints", "Pages through the log lines and events the endpoint agents sent, such as failed logins and sshd sessions, newest first; optionally only one agent's."),
    read_tool!("list_automation_log", "automations", "Pages through what Omnia's automations analysed, proposed and did, newest first, with the status of each entry."),
];

pub fn tools() -> &'static [ToolDef] {
    &TOOLS
}

/// Runs the read tool `name`; `None` when the name is not a read tool. The caller's permission
/// and level were checked by part A; the level is checked again here.
pub async fn call(ctx: &AppContext, caller: &Caller, name: &str, args: &Value) -> Option<ToolResult> {
    let tool = TOOLS.iter().find(|t| t.name == name)?;
    if caller.level < tool.min_level {
        return Some(Err(ToolError::Refused { code: "forbidden", message: "The token's role may not use this tool.".into() }));
    }
    Some(run(&ctx.pool, name, args).await.map(|mut answer| {
        strip_secret_keys(&mut answer);
        answer
    }))
}

async fn run(pool: &SqlitePool, name: &str, raw: &Value) -> ToolResult {
    let (params, required, paged) = params_of(name);
    let args = Args::parse(raw, params, required, paged)?;
    match name {
        "omnia_overview" => devices::overview(pool).await,
        "list_devices" => devices::list_devices(pool, &args).await,
        "get_device" => devices::get_device(pool, &args).await,
        "network_status" => devices::network_status(pool, &args).await,
        "list_threats" => security::list_threats(pool, &args).await,
        "get_threat" => security::get_threat(pool, &args).await,
        "list_vulnerabilities" => security::list_vulnerabilities(pool, &args).await,
        "get_vulnerability" => security::get_vulnerability(pool, &args).await,
        "list_iot_devices" => assets::list_iot_devices(pool, &args).await,
        "list_ot_assets" => assets::list_ot_assets(pool, &args).await,
        "list_biomedical_assets" => assets::list_biomedical_assets(pool, &args).await,
        "get_structure" => org::get_structure(pool).await,
        "list_reports" => org::list_reports(pool, &args).await,
        "get_report" => org::get_report(pool, &args).await,
        "list_scan_history" => org::list_scan_history(pool, &args).await,
        "list_automation_log" => org::list_automation_log(pool, &args).await,
        "list_endpoint_agents" => endpoints::list_endpoint_agents(pool, &args).await,
        "get_endpoint_agent" => endpoints::get_endpoint_agent(pool, &args).await,
        "list_fim_changes" => endpoint_logs::list_fim_changes(pool, &args).await,
        "list_endpoint_events" => endpoint_logs::list_endpoint_events(pool, &args).await,
        _ => Err(ToolError::NotFound),
    }
}

/// Words that make a key name look like it holds a secret.
const SECRET_WORDS: [&str; 14] =
    ["password", "passwd", "pwd", "secret", "token", "apikey", "api_key", "private", "community", "credential", "totp", "2fa", "session", "cookie"];

/// Whether a field name looks like it holds a secret (`password`, `snmp_community`, `api_key`,
/// `token_hash`...).
pub fn looks_secret(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    SECRET_WORDS.iter().any(|w| name.contains(w)) || name == "key" || name.ends_with("_key") || name.ends_with("hash") || name == "otp"
}

/// Drops every key named like a secret, at any depth. The queries never read such a column; this
/// keeps a mistake in a later change from reaching an agent.
fn strip_secret_keys(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|key, _| {
                let keep = !looks_secret(key);
                if !keep {
                    tracing::warn!("mcp read tool: a field named like a secret was dropped from an answer");
                }
                keep
            });
            map.values_mut().for_each(strip_secret_keys);
        }
        Value::Array(items) => items.iter_mut().for_each(strip_secret_keys),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_read_tool_is_a_read_and_pages_where_it_lists() {
        for tool in tools() {
            let expected = if tool.name == "list_endpoint_agents" { Level::Admin } else { Level::Read };
            assert!(!tool.action && tool.min_level == expected, "{}", tool.name);
            let schema = (tool.input_schema)();
            assert_eq!(schema["additionalProperties"], false, "{}", tool.name);
            let pages = schema["properties"].get("cursor").is_some();
            assert_eq!(pages, tool.name.starts_with("list_"), "{}", tool.name);
            let words = tool.description.split_whitespace().count();
            assert!(words > 5 && words < 60, "{}", tool.name);
        }
    }

    #[test]
    fn secret_names_are_recognised() {
        for name in ["password", "Password_Hash", "snmp_community", "api_key", "token", "token_hash", "client_secret", "totp_secret", "key", "session_id", "private_key"] {
            assert!(looks_secret(name), "{name}");
        }
        for name in ["name", "kev", "status", "keyboard", "mac", "ip", "monitor", "hostname", "details", "kind"] {
            assert!(!looks_secret(name), "{name}");
        }
        let mut answer = json!({ "devices": [{ "name": "pc", "password": "x", "nested": { "api_key": "y" } }] });
        strip_secret_keys(&mut answer);
        assert_eq!(answer, json!({ "devices": [{ "name": "pc", "nested": {} }] }));
    }
}
