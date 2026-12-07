// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The normalised cloud model shared by every provider (A, B, C collect into it; C's rules read only it).
//! Everything here comes from a cloud API and is attacker-controllable: strings go through `clean`.
//! In `data`, `null` means "not readable", never "fine".

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Resource kinds (`cloud_resources.kind`). Keys of `Resource.data` per kind (see the spec):
/// - `vm`: state, instance_type, image, os, public_ips[], private_ips[], hostname, firewall_ids[]
/// - `public_ip`: ip, attached_to
/// - `firewall`: rules[] {direction "in"|"out", protocol "tcp"|"udp"|"icmp"|"all", port_from, port_to, sources[]}, attached_to[]
/// - `disk`: encrypted (bool|null), attached_to, size_gb
/// - `snapshot`: encrypted (bool|null), public (bool|null)
/// - `database`: engine, public (bool|null), encrypted (bool|null), authorized_networks[]
/// - `bucket`: public (bool|null), encrypted (bool|null)
/// - `key`: owner, is_root, age_days, last_used_days (int|null), active
/// - `account`: root_mfa (bool|null), root_keys (int|null)
/// - `audit_log`: enabled (bool|null), all_regions (bool|null)
pub const KINDS: [&str; 10] = ["vm", "public_ip", "firewall", "disk", "snapshot", "database", "bucket", "key", "account", "audit_log"];

/// Fixed rule ids (`cloud_findings.rule_id`, `cloud.rule.<id>` in the UI, `server_msg.cloud.threat.<id>`).
pub const RULE_IDS: [&str; 13] = [
    "mgmt_port_open",
    "no_firewall",
    "bucket_public",
    "snapshot_public",
    "database_public",
    "root_no_mfa",
    "root_access_keys",
    "key_old",
    "key_unused",
    "disk_unencrypted",
    "database_unencrypted",
    "audit_log_off",
    "vm_exploited_vuln",
];

/// The ports `mgmt_port_open` watches when open to the whole Internet.
pub const MGMT_PORTS: [u16; 12] = [22, 23, 3389, 5900, 3306, 5432, 1433, 1521, 27017, 6379, 9200, 11211];

/// Longest stored string, in characters.
pub const MAX_TEXT_CHARS: usize = 256;

/// One normalised resource.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Resource {
    pub kind: String,
    /// The provider's own id (instance id, ARN, resource id…), unique per account and kind.
    pub provider_id: String,
    pub region: String,
    pub name: String,
    pub data: Value,
}

/// What one sync read: the resources, and the APIs that could not be read (with why).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Collection {
    pub resources: Vec<Resource>,
    pub not_checked: Vec<(String, CollectError)>,
}

/// Fixed error codes; provider answers are never echoed (`server_msg.cloud.error.<code>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectError {
    AuthFailed,
    PermissionDenied,
    Network,
    RateLimited,
    BadAnswer,
    NotAllowedHost,
    InvalidInput,
}

impl CollectError {
    pub fn code(self) -> &'static str {
        match self {
            Self::AuthFailed => "auth_failed",
            Self::PermissionDenied => "permission_denied",
            Self::Network => "network",
            Self::RateLimited => "rate_limited",
            Self::BadAnswer => "bad_answer",
            Self::NotAllowedHost => "not_allowed_host",
            Self::InvalidInput => "invalid_input",
        }
    }
}

/// Size limits of one sync.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Caps {
    pub max_resources: usize,
}

impl Caps {
    pub fn for_profile(lite: bool) -> Self {
        Self { max_resources: if lite { 1_000 } else { 5_000 } }
    }
}

/// The opened credentials of one account (the JSON object the Admin entered; keys per provider in the spec).
pub type Credentials = Map<String, Value>;

/// Control characters, bidi overrides and zero-width characters.
fn unsafe_char(c: char) -> bool {
    c.is_control() || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// A cloud-supplied string made safe to store: one line, unsafe characters removed, spaces collapsed,
/// cut to `MAX_TEXT_CHARS`. HTML escaping still happens where it is rendered.
pub fn clean(raw: &str) -> String {
    let spaced: String = raw.chars().map(|c| if unsafe_char(c) { ' ' } else { c }).collect();
    spaced.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(MAX_TEXT_CHARS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_strips_control_and_bidi_and_caps() {
        assert_eq!(clean("web\u{202E}01\nprod"), "web 01 prod");
        assert_eq!(clean(&"a".repeat(1000)).chars().count(), MAX_TEXT_CHARS);
    }

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(CollectError::PermissionDenied.code(), "permission_denied");
        assert_eq!(CollectError::NotAllowedHost.code(), "not_allowed_host");
    }

    #[test]
    fn lite_caps_are_smaller() {
        assert!(Caps::for_profile(true).max_resources < Caps::for_profile(false).max_resources);
    }
}
