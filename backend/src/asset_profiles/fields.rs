// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The technical card of each device kind (session 4e A): which fields it has, of what type,
//! in which group, and whether Omnia can fill it by itself (`auto`). Labels are not here: the
//! frontend translates `asset_profile.kind.<kind>` and `asset_profile.field.<key>`.
//!
//! Every value is checked here, typed by a person (`check`, refusals name a reason code) or read
//! from a device (`clean_device_text`, cut and stripped, never refused).

use serde_json::{json, Value};

/// Characters of a one-line text field.
pub const TEXT_MAX: usize = 200;
/// Characters of a multi-line field.
pub const TEXTAREA_MAX: usize = 4000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldType {
    Text,
    Int { min: i64, max: i64 },
    /// ISO date `YYYY-MM-DD`.
    Date,
    /// IPv4 or IPv6 address.
    Ip,
    Textarea,
    Select(&'static [&'static str]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldDef {
    pub key: &'static str,
    pub ty: FieldType,
    pub group: &'static str,
    pub auto: bool,
}

const fn field(key: &'static str, ty: FieldType, group: &'static str, auto: bool) -> FieldDef {
    FieldDef { key, ty, group, auto }
}

use FieldType::{Date, Int, Ip, Select, Text, Textarea};

pub const KINDS: [&str; 10] = ["switch", "router", "firewall", "access_point", "printer", "server", "pc", "plc", "ups", "other"];

const HA_ROLES: &[&str] = &["standalone", "active", "passive"];
const PLC_PROTOCOLS: &[&str] = &["modbus_tcp", "profinet", "ethernet_ip", "s7", "opc_ua", "bacnet", "other"];

/// Fields of every kind, in the order the card shows them.
const COMMON: [FieldDef; 15] = [
    field("manufacturer", Text, "identity", true),
    field("model", Text, "identity", true),
    field("serial", Text, "identity", true),
    field("firmware", Text, "identity", true),
    field("mgmt_ip", Ip, "network", true),
    field("hostname", Text, "network", true),
    field("rack", Text, "location", false),
    field("rack_unit", Int { min: 1, max: 100 }, "location", false),
    field("location_note", Text, "location", true),
    field("purchase_date", Date, "lifecycle", false),
    field("warranty_end", Date, "lifecycle", false),
    field("end_of_support", Date, "lifecycle", false),
    field("contract", Text, "lifecycle", false),
    field("owner", Text, "lifecycle", false),
    field("notes", Textarea, "lifecycle", false),
];

const SWITCH: [FieldDef; 5] = [
    field("port_count", Int { min: 1, max: 1024 }, "specific", false),
    field("uplinks", Text, "specific", false),
    field("vlans", Textarea, "specific", false),
    field("stack_members", Int { min: 1, max: 16 }, "specific", false),
    field("poe_budget_w", Int { min: 0, max: 100_000 }, "specific", false),
];
const ROUTER: [FieldDef; 2] = [field("wan_links", Text, "specific", false), field("routing_protocols", Text, "specific", false)];
const FIREWALL: [FieldDef; 2] = [field("ha_role", Select(HA_ROLES), "specific", false), field("license_end", Date, "specific", false)];
const ACCESS_POINT: [FieldDef; 2] = [field("ssids", Text, "specific", false), field("controller", Text, "specific", false)];
const PRINTER: [FieldDef; 1] = [field("page_count", Int { min: 0, max: 2_000_000_000 }, "specific", true)];
const SERVER: [FieldDef; 4] = [
    field("cpu", Text, "specific", false),
    field("ram_gb", Int { min: 0, max: 1_048_576 }, "specific", false),
    field("os", Text, "specific", false),
    field("role", Text, "specific", false),
];
const PC: [FieldDef; 2] = [field("assigned_user", Text, "specific", false), field("os", Text, "specific", false)];
const PLC: [FieldDef; 2] = [field("protocol", Select(PLC_PROTOCOLS), "specific", false), field("rack_slot", Text, "specific", false)];
const UPS: [FieldDef; 2] = [field("battery_date", Date, "specific", false), field("load_percent", Int { min: 0, max: 100 }, "specific", true)];

/// The fields only `kind` has (empty for `other` and an unknown kind).
fn specific(kind: &str) -> &'static [FieldDef] {
    match kind {
        "switch" => &SWITCH,
        "router" => &ROUTER,
        "firewall" => &FIREWALL,
        "access_point" => &ACCESS_POINT,
        "printer" => &PRINTER,
        "server" => &SERVER,
        "pc" => &PC,
        "plc" => &PLC,
        "ups" => &UPS,
        _ => &[],
    }
}

/// Every field of `kind`, the common ones first.
pub fn fields_of(kind: &str) -> impl Iterator<Item = &'static FieldDef> {
    COMMON.iter().chain(specific(kind).iter())
}

pub fn field_of(kind: &str, key: &str) -> Option<&'static FieldDef> {
    fields_of(kind).find(|f| f.key == key)
}

fn field_json(f: &FieldDef) -> Value {
    let (name, extra) = match f.ty {
        Text => ("text", json!({ "max_length": TEXT_MAX })),
        Textarea => ("textarea", json!({ "max_length": TEXTAREA_MAX })),
        Int { min, max } => ("int", json!({ "min": min, "max": max })),
        Date => ("date", json!({})),
        Ip => ("ip", json!({})),
        Select(options) => ("select", json!({ "options": options })),
    };
    let mut out = json!({ "key": f.key, "type": name, "group": f.group, "auto": f.auto });
    if let (Some(out), Value::Object(extra)) = (out.as_object_mut(), extra) {
        out.extend(extra);
    }
    out
}

/// `GET /api/asset-types`: every kind with its fields.
pub fn types_json() -> Value {
    Value::Array(KINDS.iter().map(|kind| json!({ "kind": kind, "fields": fields_of(kind).map(field_json).collect::<Vec<_>>() })).collect())
}

/// Why a typed value is refused (the frontend translates `asset_profile.error.<reason>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    NotText,
    TooLong,
    NotAnInt,
    OutOfRange,
    NotADate,
    NotAnIp,
    NotAnOption,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Refusal::NotText => "not_text",
            Refusal::TooLong => "too_long",
            Refusal::NotAnInt => "not_an_int",
            Refusal::OutOfRange => "out_of_range",
            Refusal::NotADate => "not_a_date",
            Refusal::NotAnIp => "not_an_ip",
            Refusal::NotAnOption => "not_an_option",
        }
    }
}

fn bidi(c: char) -> bool {
    matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Control and bidi characters removed (line breaks and tabs kept when `multiline`), trimmed.
fn strip(raw: &str, multiline: bool) -> String {
    raw.chars().filter(|c| !bidi(*c) && (!c.is_control() || (multiline && matches!(c, '\n' | '\t')))).collect::<String>().trim().to_string()
}

/// Text read from a device (SNMP, scan): one line, no control or bidi characters, at most
/// `TEXT_MAX` characters. None when nothing is left.
pub fn clean_device_text(raw: &str) -> Option<String> {
    let one_line: String = raw.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let text: String = strip(&one_line, false).chars().take(TEXT_MAX).collect::<String>().trim().to_string();
    (!text.is_empty()).then_some(text)
}

/// The value to store for `f`, from what a person sent. `Ok(None)`: the field is cleared (null
/// or an empty text).
pub fn check(f: &FieldDef, raw: &Value) -> Result<Option<Value>, Refusal> {
    if raw.is_null() {
        return Ok(None);
    }
    if let Int { min, max } = f.ty {
        let n = match raw {
            Value::Number(n) => n.as_i64().ok_or(Refusal::NotAnInt)?,
            Value::String(s) if s.trim().is_empty() => return Ok(None),
            Value::String(s) => s.trim().parse::<i64>().map_err(|_| Refusal::NotAnInt)?,
            _ => return Err(Refusal::NotAnInt),
        };
        return if (min..=max).contains(&n) { Ok(Some(json!(n))) } else { Err(Refusal::OutOfRange) };
    }
    let Value::String(raw) = raw else { return Err(Refusal::NotText) };
    let text = strip(raw, f.ty == Textarea);
    if text.is_empty() {
        return Ok(None);
    }
    match f.ty {
        Text if text.chars().count() > TEXT_MAX => Err(Refusal::TooLong),
        Textarea if text.chars().count() > TEXTAREA_MAX => Err(Refusal::TooLong),
        Date if text.len() != 10 || chrono::NaiveDate::parse_from_str(&text, "%Y-%m-%d").is_err() => Err(Refusal::NotADate),
        Ip => text.parse::<std::net::IpAddr>().map(|ip| Some(json!(ip.to_string()))).map_err(|_| Refusal::NotAnIp),
        Select(options) if !options.contains(&text.as_str()) => Err(Refusal::NotAnOption),
        _ => Ok(Some(json!(text))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_has_the_common_fields_once_and_its_own() {
        for kind in KINDS {
            let keys: Vec<&str> = fields_of(kind).map(|f| f.key).collect();
            let mut unique = keys.clone();
            unique.sort_unstable();
            unique.dedup();
            assert_eq!(unique.len(), keys.len(), "{kind}");
            assert_eq!(&keys[..15], COMMON.map(|f| f.key).as_slice());
        }
        assert_eq!(fields_of("other").count(), 15);
        assert!(field_of("switch", "poe_budget_w").is_some());
        assert!(field_of("router", "poe_budget_w").is_none());
        let types = types_json();
        assert_eq!(types.as_array().unwrap().len(), 10);
        assert_eq!(types[2]["fields"][15], json!({ "key": "ha_role", "type": "select", "group": "specific", "auto": false, "options": HA_ROLES }));
    }

    #[test]
    fn typed_values_are_checked() {
        let f = |kind, key| field_of(kind, key).unwrap();
        assert_eq!(check(f("switch", "port_count"), &json!(48)), Ok(Some(json!(48))));
        assert_eq!(check(f("switch", "port_count"), &json!(" 24 ")), Ok(Some(json!(24))));
        assert_eq!(check(f("switch", "port_count"), &json!(0)), Err(Refusal::OutOfRange));
        assert_eq!(check(f("switch", "port_count"), &json!(1.5)), Err(Refusal::NotAnInt));
        assert_eq!(check(f("switch", "port_count"), &json!("x")), Err(Refusal::NotAnInt));
        assert_eq!(check(f("switch", "warranty_end"), &json!("2027-02-28")), Ok(Some(json!("2027-02-28"))));
        for bad in ["2027-02-30", "27-02-28", "2027-2-8", "2027-02-28T00:00"] {
            assert_eq!(check(f("switch", "warranty_end"), &json!(bad)), Err(Refusal::NotADate), "{bad}");
        }
        assert_eq!(check(f("switch", "mgmt_ip"), &json!(" 10.0.0.1 ")), Ok(Some(json!("10.0.0.1"))));
        assert_eq!(check(f("switch", "mgmt_ip"), &json!("2001:DB8::1")), Ok(Some(json!("2001:db8::1"))));
        assert_eq!(check(f("switch", "mgmt_ip"), &json!("10.0.0.256")), Err(Refusal::NotAnIp));
        assert_eq!(check(f("firewall", "ha_role"), &json!("active")), Ok(Some(json!("active"))));
        assert_eq!(check(f("firewall", "ha_role"), &json!("boss")), Err(Refusal::NotAnOption));
        assert_eq!(check(f("switch", "model"), &json!("x".repeat(TEXT_MAX + 1))), Err(Refusal::TooLong));
        assert_eq!(check(f("switch", "model"), &json!(5)), Err(Refusal::NotText));
        assert_eq!(check(f("switch", "model"), &json!("  ")), Ok(None));
        assert_eq!(check(f("switch", "model"), &Value::Null), Ok(None));
        assert_eq!(check(f("switch", "model"), &json!("a\u{202e}b\u{0}c")), Ok(Some(json!("abc"))));
        assert_eq!(check(f("switch", "notes"), &json!("line 1\nline 2\u{7}")), Ok(Some(json!("line 1\nline 2"))));
    }

    #[test]
    fn device_text_is_one_short_clean_line() {
        assert_eq!(clean_device_text("  Cisco\r\nIOS\u{202e} "), Some("Cisco  IOS".into()));
        assert_eq!(clean_device_text("\u{0}\u{1}"), None);
        assert_eq!(clean_device_text(&"y".repeat(500)).unwrap().chars().count(), TEXT_MAX);
    }
}
