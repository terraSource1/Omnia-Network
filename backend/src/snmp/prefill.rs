// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The SNMP form opened for a discovered device (session 19h B): its address and a name, nothing
//! else. No community, user or password is guessed or stored here: the person types them in the
//! form, which creates the device through `POST /api/snmp/devices` as usual.

use super::routes::{pollable, MAX_NAME_CHARS};
use serde::Serialize;
use std::net::IpAddr;

/// The fields the SNMP form is filled with (`{address, name}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Prefill {
    pub address: String,
    pub name: String,
}

/// The prefill for the device at `ip` named `name` (scan text: control and bidi characters
/// removed, cut to the form's limit; empty: the address). `None` when `ip` is not an address
/// Omnia may poll.
pub fn prefill(ip: &str, name: &str) -> Option<Prefill> {
    let ip: IpAddr = ip.trim().parse().ok().filter(|ip| pollable(*ip))?;
    let address = ip.to_string();
    let name: String = crate::device_triage::shown_text(name).chars().take(MAX_NAME_CHARS).collect::<String>().trim().to_string();
    let name = if name.is_empty() { address.clone() } else { name };
    Some(Prefill { address, name })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefill_holds_a_pollable_address_and_a_clean_name_only() {
        let p = prefill(" 10.0.0.7 ", "core-sw\u{202e}\u{0}").unwrap();
        assert_eq!(p, Prefill { address: "10.0.0.7".into(), name: "core-sw".into() });
        assert_eq!(prefill("10.0.0.7", "  ").unwrap().name, "10.0.0.7");
        assert_eq!(prefill("10.0.0.7", &"x".repeat(200)).unwrap().name.chars().count(), MAX_NAME_CHARS);
        for bad in ["", "nope", "0.0.0.0", "255.255.255.255", "224.0.0.1"] {
            assert_eq!(prefill(bad, "x"), None, "{bad}");
        }
        let json = serde_json::to_value(prefill("10.0.0.7", "a").unwrap()).unwrap();
        assert_eq!(json, serde_json::json!({ "address": "10.0.0.7", "name": "a" }));
    }
}
