// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Physical-layer health of the wired interfaces, as `CableDiagnostics`
//! (src/core/cable_diagnostics.py): sysfs link state and error counters, and a TDR cable
//! test through `ethtool --cable-test` on interfaces from that list only.
//!
//! Linux only: Windows and macOS have neither sysfs nor ethtool. There the report is empty
//! with the fixed reason `not_available_on_os`, and a cable test answers the same, untried.

use regex::RegexBuilder;
use serde_json::{json, Map, Value};
use std::path::Path;
use std::time::Duration;

const NET_DIR: &str = "/sys/class/net";
const VIRTUAL_PREFIXES: [&str; 8] = ["lo", "docker", "veth", "virbr", "br-", "tailscale", "tun", "tap"];
const ETHTOOL_TIMEOUT: Duration = Duration::from_secs(5);
/// Whether this system can read cable diagnostics at all.
pub const AVAILABLE: bool = cfg!(target_os = "linux");
/// The fixed reason given where they cannot be read (translated by the frontend).
pub const NOT_AVAILABLE_REASON: &str = "not_available_on_os";

/// Wired interfaces, sorted (no loopback, bridges, tunnels or wireless).
pub fn physical_interfaces() -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(NET_DIR) else { return Vec::new() };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| !VIRTUAL_PREFIXES.iter().any(|p| name.starts_with(p)))
        .filter(|name| {
            let base = Path::new(NET_DIR).join(name);
            !base.join("wireless").exists() && !base.join("phy80211").exists()
        })
        .collect();
    names.sort();
    names
}

fn read_str(path: &Path, default: &str) -> String {
    std::fs::read_to_string(path).map(|s| s.trim().to_string()).unwrap_or_else(|_| default.to_string())
}

/// Python's `int(content) if content.isdigit() else default` ("-1" is not digits).
fn read_int(path: &Path) -> u64 {
    let text = read_str(path, "");
    if !text.is_empty() && text.chars().all(|c| c.is_ascii_digit()) {
        text.parse().unwrap_or(0)
    } else {
        0
    }
}

/// `get_interface_stats`
pub fn interface_stats(iface: &str) -> Value {
    let base = Path::new(NET_DIR).join(iface);
    if !base.exists() {
        return json!({ "error": format!("Interface {iface} not found") });
    }
    let operstate = read_str(&base.join("operstate"), "unknown");
    let speed = read_int(&base.join("speed"));
    let duplex = read_str(&base.join("duplex"), "unknown");
    let stats = base.join("statistics");
    let counter = |name: &str| read_int(&stats.join(name));
    let (crc, frame, rx_errors, tx_errors, dropped, collisions) =
        (counter("rx_crc_errors"), counter("rx_frame_errors"), counter("rx_errors"), counter("tx_errors"), counter("rx_dropped"), counter("collisions"));
    let mac = read_str(&base.join("address"), "").to_uppercase();

    let mut issues = Vec::new();
    let mut status = "HEALTHY";
    if operstate == "down" {
        status = "DISCONNECTED";
        issues.push("Cable disconnected or port disabled (Link DOWN)".to_string());
    } else {
        if speed == 10 || speed == 100 {
            issues.push(format!("Reduced speed to {speed} Mbps: potential damage on cable pairs 4-5 or 7-8."));
            status = "DEGRADED";
        }
        if crc > 0 || frame > 0 {
            issues.push(format!(
                "Detected {crc} CRC errors and {frame} frame errors: potential cable crushing, electromagnetic interference, or faulty plug."
            ));
            status = "FAULT_SUSPECTED";
        }
        if collisions > 0 {
            issues.push(format!("Detected {collisions} link collisions."));
        }
    }
    json!({
        "interface": iface, "mac_address": mac, "operstate": operstate, "speed_mbps": speed, "duplex": duplex,
        "rx_crc_errors": crc, "rx_frame_errors": frame, "rx_errors": rx_errors, "tx_errors": tx_errors,
        "rx_dropped": dropped, "collisions": collisions, "status": status, "issues": issues,
    })
}

/// `scan_all_cables`
pub fn scan_all() -> Vec<Value> {
    physical_interfaces().iter().map(|iface| interface_stats(iface)).collect()
}

/// "Pair A: OK" style lines of the ethtool output.
fn parse_pairs(output: &str) -> Map<String, Value> {
    let mut pairs = Map::new();
    for name in ["Pair A", "Pair B", "Pair C", "Pair D"] {
        let pattern = RegexBuilder::new(&format!(r"{name}:\s*([A-Za-z0-9_ -]+)")).case_insensitive(true).build().expect("valid pattern");
        if let Some(m) = pattern.captures(output).and_then(|c| c.get(1)) {
            pairs.insert(name.into(), json!(m.as_str().trim()));
        }
    }
    pairs
}

/// `run_tdr_cable_test`: the interface must be one of `physical_interfaces()`, so nothing
/// the client sends reaches the command line unless it names a real wired port.
pub async fn run_tdr_test(iface: &str) -> Value {
    if !AVAILABLE {
        return json!({
            "interface": iface, "tdr_supported": false, "raw_output": "", "pairs": {},
            "summary": "Cable diagnostics need Linux (sysfs and ethtool): not available on this system.",
            "reason": NOT_AVAILABLE_REASON, "link_stats": Value::Null,
        });
    }
    let known = tokio::task::spawn_blocking(physical_interfaces).await.unwrap_or_default();
    if !known.iter().any(|k| k == iface) {
        return json!({ "interface": iface, "error": format!("Interface '{iface}' is invalid or non-physical.") });
    }
    let mut result = Map::new();
    result.insert("interface".into(), json!(iface));
    let mut supported = false;
    let mut raw_output = String::new();
    let mut pairs = Map::new();
    let summary;

    let child = tokio::process::Command::new("ethtool").args(["--cable-test", iface]).kill_on_drop(true).output();
    match tokio::time::timeout(ETHTOOL_TIMEOUT, child).await {
        Err(_) => summary = "Timeout while running cable test.".to_string(),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => summary = "'ethtool' command is not installed on the system.".to_string(),
        Ok(Err(e)) => summary = format!("Cable diagnostics error: {e}"),
        Ok(Ok(out)) => {
            raw_output = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            let lower = raw_output.to_lowercase();
            if lower.contains("not supported") {
                summary = "Local Ethernet controller does not support native hardware TDR or root permissions are missing.".to_string();
            } else if out.status.success() {
                supported = true;
                summary = "TDR diagnostics started successfully.".to_string();
                pairs = parse_pairs(&raw_output);
            } else {
                let trimmed = raw_output.trim();
                summary = format!("Ethtool output: {}", if trimmed.is_empty() { "No output" } else { trimmed });
            }
        }
    }
    result.insert("tdr_supported".into(), json!(supported));
    result.insert("raw_output".into(), json!(raw_output));
    result.insert("pairs".into(), Value::Object(pairs));
    result.insert("summary".into(), json!(summary));
    let name = iface.to_string();
    let stats = tokio::task::spawn_blocking(move || interface_stats(&name)).await.unwrap_or(Value::Null);
    result.insert("link_stats".into(), stats);
    Value::Object(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_ethtool_pairs() {
        let out = "Cable test started for device eth0.\nPair A code OK\npair b: Open Circuit\nPair C: Short within Pair\n";
        let pairs = parse_pairs(out);
        assert_eq!(pairs.get("Pair B"), Some(&json!("Open Circuit")));
        assert_eq!(pairs.get("Pair C"), Some(&json!("Short within Pair")));
        assert!(!pairs.contains_key("Pair A"));
    }

    #[test]
    fn virtual_interfaces_are_not_listed() {
        assert!(!physical_interfaces().iter().any(|i| i == "lo"));
    }
}
