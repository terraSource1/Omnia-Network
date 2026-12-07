// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! MITRE ATT&CK technique of a threat type, as `attack_technique` in
//! src/core/mitre_attack.py (the mapping itself is generated from Python).

use crate::generated_tables::ATTACK_TECHNIQUES;
use serde_json::{json, Value};

/// `{id, tactic, url}`, or null when the threat type has no technique.
pub fn attack_technique(threat_type: &str) -> Value {
    match ATTACK_TECHNIQUES.iter().find(|(kind, ..)| *kind == threat_type) {
        Some((_, id, tactic)) => json!({
            "id": id,
            "tactic": tactic,
            "url": format!("https://attack.mitre.org/techniques/{}/", id.replace('.', "/")),
        }),
        None => Value::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_python_mapping() {
        assert_eq!(attack_technique("ARP_SPOOFING")["url"], "https://attack.mitre.org/techniques/T1557/002/");
        assert_eq!(attack_technique("AGGRESSIVE_PORT_SCAN")["tactic"], "discovery");
        assert_eq!(attack_technique("ROGUE_PRIVATE_DEVICE"), Value::Null);
    }
}
