// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Autopilot `new_device_triage`: after a LAN scan, unregistered hardware is classified by
//! fixed rules (`low` / `unknown` / `suspicious`) and proposed for registration in
//! `Asset_Hardware`, as the activity's level says.
//!
//! Scan data is attacker-controlled: a device chooses its hostname and MAC. The hostname is only
//! stored for display (control characters removed, cut to 128 characters) and never reaches the
//! classifier, the suggested name/type or the handler. The classifier sees only facts Omnia
//! established itself: the MAC's bits, the OUI table, the inventory and the quarantine list.
//! Only `low` is ever registered without a person (`auto`): an attacker must not get a device
//! into the inventory by itself.

use crate::automation::{self, AutomationLevel};
use crate::automation_log::{self, HandlerOutcome, NewEntry};
use crate::context::AppContext;
use crate::network_scanner::{is_unknown_vendor, scanner_vendor, suggest_device_type_and_name};
use serde_json::{json, Value};
use std::net::Ipv4Addr;

pub const ACTIVITY: &str = "new_device_triage";
pub const ACTION: &str = "register_device";
const ACTOR: &str = "omnia";
/// A device whose registration a person rejected is not proposed again for this many days
/// (counted from the rejection), so it does not come back at every scan.
pub const REJECT_COOLDOWN_DAYS: i64 = 30;
/// Scan text (hostname, vendor) is cut to this many characters before it is stored.
const MAX_SHOWN_CHARS: usize = 128;
/// Set on every row the handler inserts; the undo deletes a row only while it still carries it.
pub const NOTE: &str = "Registrato da Omnia Autopilot";
const UNKNOWN_TYPE: &str = "Sconosciuto";
const UNASSIGNED: &str = "Da assegnare";
/// The scanner's generic suggestion ("Hardware LAN .x") means it found no type.
const GENERIC_NAME_PREFIX: &str = "Hardware LAN";
/// The types `suggest_device_type_and_name` can return, and the generic printer the IoT
/// classifier may suggest (`iot::classify`); the handler stores no other.
const KNOWN_TYPES: [&str; 8] = ["Stampante", "Stampante Etichette", "Stampante Multifunzione", "Access Point", "Terminale Rugged", "Smartphone", "Terminale Fisso", "PC Industriale"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Risk {
    Low,
    Unknown,
    Suspicious,
}

impl Risk {
    pub fn as_str(self) -> &'static str {
        match self {
            Risk::Low => "low",
            Risk::Unknown => "unknown",
            Risk::Suspicious => "suspicious",
        }
    }

    /// The fixed reason id written to the action log.
    pub fn reason(self) -> &'static str {
        match self {
            Risk::Low => "risk_low",
            Risk::Unknown => "risk_unknown",
            Risk::Suspicious => "risk_suspicious",
        }
    }
}

/// What Omnia knows about one device, all established by Omnia itself (no scan text).
#[derive(Clone, Debug, Default)]
pub struct Signals {
    /// Normalised MAC (`AA:BB:CC:DD:EE:FF`).
    pub mac: String,
    /// The OUI table knows the vendor.
    pub vendor_known: bool,
    /// A device type could be suggested from the vendor and the probed ports.
    pub has_type: bool,
    /// A registered asset with a different MAC already has this IP.
    pub ip_taken: bool,
    /// The MAC is in `Quarantined_Devices`.
    pub quarantined: bool,
}

/// Whether a device is risky for more than its MAC: its IP belongs to another registered device,
/// or its MAC is quarantined. A private (randomised) Wi-Fi address alone is not.
pub async fn risky_beyond_mac(ctx: &AppContext, ip: &str, mac: &str) -> bool {
    exists(ctx, "SELECT 1 FROM Asset_Hardware WHERE TRIM(IP_Address) = ? AND UPPER(TRIM(MAC_Address)) != ? LIMIT 1", &[ip, mac]).await
        || exists(ctx, "SELECT 1 FROM Quarantined_Devices WHERE UPPER(TRIM(mac_address)) = ? LIMIT 1", &[mac]).await
}

/// Locally administered (randomised) or multicast MAC: the first octet's two low bits.
fn mac_is_not_burned_in(mac: &str) -> bool {
    u8::from_str_radix(mac.get(..2).unwrap_or(""), 16).map_or(true, |first| first & 0x03 != 0)
}

/// The fixed risk rules: `suspicious` (randomised / multicast MAC, IP of another registered
/// device, quarantined MAC) beats `unknown` (no vendor or no type) beats `low`.
pub fn classify(s: &Signals) -> Risk {
    if mac_is_not_burned_in(&s.mac) || s.ip_taken || s.quarantined {
        Risk::Suspicious
    } else if !s.vendor_known || !s.has_type {
        Risk::Unknown
    } else {
        Risk::Low
    }
}

/// `^[0-9A-F]{2}(:[0-9A-F]{2}){5}$` after upper-casing (and `-` read as `:`), else `None`.
pub fn normalize_mac(raw: &str) -> Option<String> {
    let mac = raw.trim().to_uppercase().replace('-', ":");
    let valid = mac.len() == 17
        && mac.char_indices().all(|(i, c)| if i % 3 == 2 { c == ':' } else { c.is_ascii_hexdigit() });
    valid.then_some(mac)
}

/// Scan text made safe to store and show: control and bidi-override characters removed, trimmed,
/// cut to 128 characters. HTML escaping happens where it is rendered.
pub fn shown_text(raw: &str) -> String {
    let bidi = |c: char| matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
    raw.chars().filter(|c| !c.is_control() && !bidi(*c)).collect::<String>().trim().chars().take(MAX_SHOWN_CHARS).collect()
}

/// The suggestion from the vendor and the probed printer port only, never from the hostname.
/// `None` when the scanner falls back to its generic guess.
fn suggestion(ip: &str, vendor: &str, port_9100: bool) -> Option<(String, String)> {
    let (kind, name) = suggest_device_type_and_name(ip, None, vendor, port_9100);
    (!name.starts_with(GENERIC_NAME_PREFIX)).then_some((kind, name))
}

async fn exists(ctx: &AppContext, sql: &str, binds: &[&str]) -> bool {
    let mut query = sqlx::query_scalar::<_, i64>(sql);
    for b in binds {
        query = query.bind(*b);
    }
    match query.fetch_optional(&ctx.pool).await {
        Ok(found) => found.is_some(),
        Err(e) => {
            tracing::warn!("device triage: inventory not readable: {e}");
            true
        }
    }
}

async fn mac_registered(ctx: &AppContext, mac: &str) -> bool {
    exists(ctx, "SELECT 1 FROM Asset_Hardware WHERE UPPER(TRIM(MAC_Address)) = ? LIMIT 1", &[mac]).await
}

/// One scanned device made into a log entry, or `None` when it needs no triage.
pub(crate) async fn triage(ctx: &AppContext, device: &Value, scan_id: Option<i64>, level: AutomationLevel) -> Option<(Risk, NewEntry)> {
    if crate::py_compat::truthy(&device["is_exception"]) {
        return None;
    }
    let mac = normalize_mac(device["mac_address"].as_str().unwrap_or(""))?;
    let ip: Ipv4Addr = device["ip_address"].as_str().unwrap_or("").trim().parse().ok()?;
    let ip = ip.to_string();
    if mac_registered(ctx, &mac).await
        // a person already sorted it into IoT, OT or SNMP (session 19h)
        || crate::hardware_triage::is_handled_elsewhere(&ctx.pool, &mac).await
        || automation_log::has_open(ctx, ACTIVITY, ACTION, &mac).await
        || automation_log::recently_rejected(ctx, ACTIVITY, ACTION, &mac, REJECT_COOLDOWN_DAYS).await
    {
        return None;
    }
    let vendor = scanner_vendor(ctx.threats.vendors(), &mac).await;
    let port_9100 = device["open_services"]["raw_printer_port_9100"].as_bool().unwrap_or(false);
    let suggested = suggestion(&ip, &vendor, port_9100);
    let signals = Signals {
        mac: mac.clone(),
        vendor_known: !is_unknown_vendor(&vendor),
        has_type: suggested.is_some(),
        ip_taken: exists(ctx, "SELECT 1 FROM Asset_Hardware WHERE TRIM(IP_Address) = ? AND UPPER(TRIM(MAC_Address)) != ? LIMIT 1", &[&ip, &mac]).await,
        quarantined: exists(ctx, "SELECT 1 FROM Quarantined_Devices WHERE UPPER(TRIM(mac_address)) = ? LIMIT 1", &[&mac]).await,
    };
    let risk = classify(&signals);
    let (suggested_type, suggested_name) = suggested.map_or((Value::Null, Value::Null), |(k, n)| (json!(k), json!(shown_text(&n))));
    let status = match level {
        AutomationLevel::Suggest => "proposed",
        // `auto` registers only `low` (see `on_new_devices`); the rest waits for a person
        _ => "awaiting_confirmation",
    };
    let entry = NewEntry {
        activity: ACTIVITY.into(),
        action: ACTION.into(),
        target: mac.clone(),
        level: level.as_str().into(),
        status: status.into(),
        reason: risk.reason().into(),
        actor: ACTOR.into(),
        details: json!({
            "mac": mac,
            "ip": ip,
            "vendor": shown_text(&vendor),
            "hostname": shown_text(device["hostname"].as_str().unwrap_or("")),
            "suggested_name": suggested_name,
            "suggested_type": suggested_type,
            "risk": risk.as_str(),
            "scan_id": scan_id,
        }),
        undo: None,
    };
    Some((risk, entry))
}

/// Triages the devices of a finished LAN scan (all of them: registered and excepted ones are
/// skipped here, so a device answering on a registered IP with another MAC is seen too).
/// Never fails the scan: errors are logged.
pub async fn on_new_devices(ctx: &AppContext, devices: &[Value], scan_id: Option<i64>) {
    let level = automation::level(ctx, ACTIVITY).await;
    if level == AutomationLevel::Off {
        return;
    }
    for device in devices {
        let Some((risk, entry)) = triage(ctx, device, scan_id, level).await else {
            continue;
        };
        let written = if level == AutomationLevel::Auto && risk == Risk::Low {
            let payload = entry.details.clone();
            automation_log::act(ctx, entry, ACTION, &payload).await
        } else {
            automation_log::record(ctx, entry).await
        };
        if let Err(e) = written {
            tracing::warn!("device triage: action log not writable: {e}");
        }
    }
}

/// What runs after every LAN scan, spawned so it never delays the scan's answer.
pub fn after_scan(ctx: &AppContext, devices: Vec<Value>, scan_id: Option<i64>) {
    let ctx = ctx.clone();
    tokio::spawn(async move {
        on_new_devices(&ctx, &devices, scan_id).await;
        crate::device_assignment::sweep(&ctx).await;
        crate::network_config_check::check(&ctx).await;
    });
}

/// The reason written on the proposals a registration closes.
pub const ALREADY_REGISTERED: &str = "already registered";

/// A person registered (or sorted) the device `mac` at `ip`: its open registration proposal and
/// its open quarantine proposals (matched by MAC, or by the IP they target) expire, so nothing
/// keeps waiting for a person about a device that is already in the inventory. Returns how many
/// registration and quarantine entries were closed.
pub async fn close_for_registered(ctx: &AppContext, mac: &str, ip: &str, user: &str) -> Result<(u64, u64), sqlx::Error> {
    let registrations = automation_log::close_open(ctx, ACTIVITY, ACTION, mac, ALREADY_REGISTERED, user).await?;
    let quarantines = automation_log::close_open_for_device(
        ctx,
        crate::quarantine_proposal::ACTIVITY,
        crate::quarantine_proposal::ACTION,
        // registering authorises the device: only the "unauthorized device" quarantine goes
        crate::rogue_watch::THREAT_TYPE,
        mac,
        ip,
        ALREADY_REGISTERED,
        user,
    )
    .await?;
    Ok((registrations, quarantines))
}

/// Handler `register_device` (payload = the entry's details). Uses only the MAC and IP it
/// validates itself and a type from the fixed list; the hostname is never read.
pub(crate) async fn register_device(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    let Some(mac) = payload["mac"].as_str().and_then(normalize_mac) else {
        return HandlerOutcome::Failed("invalid mac".into());
    };
    let Some(ip) = payload["ip"].as_str().and_then(|ip| ip.parse::<Ipv4Addr>().ok()) else {
        return HandlerOutcome::Failed("invalid ip".into());
    };
    // in the inventory, or sorted by a person into IoT, OT or SNMP since it was proposed
    if mac_registered(ctx, &mac).await || crate::hardware_triage::is_handled_elsewhere(&ctx.pool, &mac).await {
        // the device is registered, so its quarantine proposals no longer wait for a person either
        if let Err(e) = close_for_registered(ctx, &mac, &ip.to_string(), ACTOR).await {
            tracing::warn!("register_device: proposals of {mac} not closed: {e}");
        }
        return HandlerOutcome::Failed(ALREADY_REGISTERED.into());
    }
    let kind = payload["suggested_type"].as_str().filter(|k| KNOWN_TYPES.contains(k)).unwrap_or(UNKNOWN_TYPE);
    let name = payload["suggested_name"].as_str().map(shown_text).filter(|n| !n.is_empty()).unwrap_or_else(|| format!("Device {}", &mac[9..]));
    let department = crate::device_assignment::department_for(ctx, ip).await.unwrap_or_else(|| UNASSIGNED.into());
    let inserted = sqlx::query("INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Note) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&name)
        .bind(kind)
        .bind(&department)
        .bind(&mac)
        .bind(ip.to_string())
        .bind(NOTE)
        .execute(&ctx.pool)
        .await;
    match inserted {
        Ok(done) => HandlerOutcome::DoneWithUndo(json!({ "asset_id": done.last_insert_rowid(), "mac": mac })),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => HandlerOutcome::Failed(ALREADY_REGISTERED.into()),
        Err(e) => {
            tracing::warn!("register_device: insert failed: {e}");
            HandlerOutcome::Failed("not registered".into())
        }
    }
}

/// Handler `undo:register_device`: deletes the row only while its MAC and Note are still the ones
/// the registration wrote.
pub(crate) async fn undo_register_device(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    let (Some(id), Some(mac)) = (payload["asset_id"].as_i64(), payload["mac"].as_str().and_then(normalize_mac)) else {
        return HandlerOutcome::Failed("invalid undo payload".into());
    };
    match sqlx::query("DELETE FROM Asset_Hardware WHERE ID = ? AND MAC_Address = ? AND Note = ?").bind(id).bind(&mac).bind(NOTE).execute(&ctx.pool).await {
        Ok(done) if done.rows_affected() == 1 => HandlerOutcome::Done,
        Ok(_) => HandlerOutcome::Failed("changed since".into()),
        Err(e) => {
            tracing::warn!("undo register_device: delete failed: {e}");
            HandlerOutcome::Failed("not undone".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signals(mac: &str) -> Signals {
        Signals { mac: mac.into(), vendor_known: true, has_type: true, ..Signals::default() }
    }

    #[test]
    fn known_vendor_with_a_type_is_low() {
        assert_eq!(classify(&signals("00:1B:63:11:22:33")), Risk::Low);
    }

    #[test]
    fn missing_vendor_or_type_is_unknown() {
        assert_eq!(classify(&Signals { vendor_known: false, ..signals("00:1B:63:11:22:33") }), Risk::Unknown);
        assert_eq!(classify(&Signals { has_type: false, ..signals("00:1B:63:11:22:33") }), Risk::Unknown);
    }

    #[test]
    fn randomised_or_multicast_mac_is_suspicious() {
        for mac in ["02:1B:63:11:22:33", "DA:A1:19:00:00:01", "01:00:5E:00:00:01", "zz:zz:zz:zz:zz:zz"] {
            assert_eq!(classify(&signals(mac)), Risk::Suspicious, "{mac}");
        }
    }

    #[test]
    fn ip_clash_and_quarantine_beat_a_known_vendor() {
        assert_eq!(classify(&Signals { ip_taken: true, ..signals("00:1B:63:11:22:33") }), Risk::Suspicious);
        assert_eq!(classify(&Signals { quarantined: true, ..signals("00:1B:63:11:22:33") }), Risk::Suspicious);
        assert_eq!(classify(&Signals { quarantined: true, vendor_known: false, ..signals("00:1B:63:11:22:33") }), Risk::Suspicious);
    }

    #[test]
    fn macs_are_validated_and_normalised() {
        assert_eq!(normalize_mac(" aa-bb-cc-dd-ee-0f ").as_deref(), Some("AA:BB:CC:DD:EE:0F"));
        for bad in ["", "AA:BB:CC:DD:EE", "AA:BB:CC:DD:EE:FG", "AABBCCDDEEFF", "AA:BB:CC:DD:EE:FF:00", "AA:BB:CC:DD:EE:F'", "AA;BB:CC:DD:EE:FF"] {
            assert_eq!(normalize_mac(bad), None, "{bad}");
        }
    }

    #[test]
    fn scan_text_is_cleaned_and_cut() {
        assert_eq!(shown_text(" pc\u{0}-01\r\n\u{1b}[31m\u{202E}x "), "pc-01[31mx");
        assert_eq!(shown_text(&"é".repeat(10_000)).chars().count(), MAX_SHOWN_CHARS);
        assert_eq!(shown_text("<script>alert(1)</script>"), "<script>alert(1)</script>", "escaped where shown, not here");
    }

    #[test]
    fn the_generic_suggestion_counts_as_no_type() {
        assert_eq!(suggestion("10.0.0.20", "Netzwerkgerät (Ethernet/WLAN)", false), None);
        assert_eq!(suggestion("10.0.0.20", "", false), None, "the empty unknown vendor gives no type either");
        let (kind, _) = suggestion("10.0.0.20", "Dell Inc. (Desktop-PC / Workstation)", false).unwrap();
        assert!(KNOWN_TYPES.contains(&kind.as_str()));
        assert_eq!(suggestion("10.0.0.20", "Netzwerkgerät (Ethernet/WLAN)", true).unwrap().0, "Stampante");
        assert_eq!(suggestion("10.0.0.20", "Zebra Technologies (Stampante)", false).unwrap().0, "Stampante Etichette");
    }

    #[test]
    fn every_scanner_type_is_known_to_the_handler() {
        let vendors = ["zebra", "brother", "cisco", "datalogic", "samsung", "raspberry", "dell", "nothing"];
        for vendor in vendors {
            for port in [false, true] {
                let (kind, _) = suggest_device_type_and_name("10.0.0.20", None, vendor, port);
                assert!(KNOWN_TYPES.contains(&kind.as_str()), "{kind}");
            }
        }
    }
}
