// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! What happens to a configuration before it is stored:
//!
//! 1. `clean`: device output made plain text (no terminal escapes, no carriage returns or other
//!    control characters, no trailing spaces, a final newline).
//! 2. `Redactor::redact`: every secret value is replaced by `<redacted:xxxxxxxx>`, where `xxxxxxxx`
//!    is the start of an HMAC-SHA256 of the value under a random key of this installation
//!    (`system_settings.netconfig_redact_key`, sealed). A changed secret therefore still shows as a
//!    change, while a weak secret (an SNMP community `public`) cannot be found by hashing a word
//!    list, as a plain SHA-256 prefix would allow.
//!    Cisco-like profiles: the rest of a line after a secret keyword token (`password`, `secret`,
//!    `community`, `key`, `key-string`, `pre-shared-key`, ...) and everything after
//!    `snmp-server user`; MikroTik: the value of `password=`, `secret=`, `private-key=`, ... and the
//!    `name=` of `/snmp community` entries.
//! 3. `line_kind`: volatile lines are left out of change detection. `Noise` (`Building
//!    configuration...`, `Current configuration : N bytes`, the clock-period NTP keeps adjusting,
//!    export timestamps, checksums) is not even stored (`job`, through `for_diff`); `Stamp` lines (`! Last configuration change at ... by admin`) are dropped from the
//!    hash but kept in diffs: they tell who changed what and when, as far as the device says.
//!
//! A version is stored only when `fingerprint` (SHA-256 of the lines that are neither) changed.

use super::collect::Profile;
use hmac::{Hmac, Mac};
use regex::Regex;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::sync::LazyLock;

/// Largest configuration stored, after cleaning and redaction.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;
pub const REDACT_KEY_SETTING: &str = "netconfig_redact_key";
const TAG_HEX_CHARS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineKind {
    Config,
    /// Who/when the device says the configuration changed: in diffs, not in the hash.
    Stamp,
    /// Changes without a configuration change: neither in diffs nor in the hash.
    Noise,
}

static VOLATILE: LazyLock<Vec<(Regex, LineKind)>> = LazyLock::new(|| {
    [
        (r"^!\s*Last configuration change at ", LineKind::Stamp),
        (r"^!\s*NVRAM config last updated at ", LineKind::Stamp),
        (r"^!\s*No configuration change since last restart", LineKind::Stamp),
        (r"^!\s*Running configuration last done at", LineKind::Stamp),
        (r"^:\s*Written by ", LineKind::Stamp),
        (r"^Current configuration\s*:\s*\d+ bytes", LineKind::Noise),
        (r"^Building configuration", LineKind::Noise),
        (r"^\s*ntp clock-period ", LineKind::Noise),
        (r"^!\s*Time:", LineKind::Noise),
        (r"^Cryptochecksum:", LineKind::Noise),
        (r"^# .* by RouterOS ", LineKind::Noise),
        (r"^Running configuration:\s*$", LineKind::Noise),
    ]
    .into_iter()
    .map(|(pattern, kind)| (Regex::new(pattern).unwrap(), kind))
    .collect()
});

pub fn line_kind(line: &str) -> LineKind {
    VOLATILE.iter().find(|(re, _)| re.is_match(line)).map_or(LineKind::Config, |(_, kind)| *kind)
}

/// Terminal escape sequences (CSI and two-character escapes) some CLIs send even without a TTY.
static ESCAPES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])").unwrap());

/// Plain text: escapes, carriage returns and other control characters (tab kept) removed,
/// trailing spaces trimmed, leading and trailing empty lines dropped, one final newline.
pub fn clean(text: &str) -> String {
    let text = ESCAPES.replace_all(text, "");
    let lines: Vec<String> =
        text.split('\n').map(|line| line.chars().filter(|c| *c == '\t' || !c.is_control()).collect::<String>().trim_end().to_string()).collect();
    let start = lines.iter().position(|l| !l.is_empty()).unwrap_or(lines.len());
    let end = lines.iter().rposition(|l| !l.is_empty()).map_or(start, |i| i + 1);
    let mut out = lines[start..end].join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

/// Secret keywords of Cisco-like configurations: a whitespace-delimited token followed by a value.
static CISCO_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?P<keep>(?:.*?\s)?(?:password|passwd|secret|community|key|key-string|pre-shared-key|authentication-key|md5|wpa-psk|psk|private-key|passphrase)\s+)(?P<value>\S.*)$",
    )
    .unwrap()
});
static CISCO_SNMP_USER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^(?P<keep>\s*snmp-server\s+user\s+)(?P<value>\S.*)$").unwrap());
/// MikroTik `key=value` secrets (a value may be quoted).
static MIKROTIK_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?P<keep>(?:^|\s)(?:password|secret|authentication-key|pre-shared-key|wpa-pre-shared-key|wpa2-pre-shared-key|private-key|passphrase|authentication-password|encryption-password|auth-key|psk)=)(?P<value>"(?:[^"\\]|\\.)*"|\S*)"#,
    )
    .unwrap()
});
static MIKROTIK_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)(?P<keep>(?:^|\s)name=)(?P<value>"(?:[^"\\]|\\.)*"|\S*)"#).unwrap());

/// Replaces secret values with keyed tags.
pub struct Redactor {
    key: Vec<u8>,
}

impl Redactor {
    pub fn new(key: &[u8]) -> Self {
        Self { key: key.to_vec() }
    }

    /// `<redacted:xxxxxxxx>`: the first 8 hex characters of HMAC-SHA256(key, value).
    pub fn tag(&self, value: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC takes any key length");
        mac.update(value.as_bytes());
        let hex = hex::encode(mac.finalize().into_bytes());
        format!("<redacted:{}>", &hex[..TAG_HEX_CHARS])
    }

    fn cisco_line(&self, line: &str) -> String {
        for re in [&*CISCO_SNMP_USER, &*CISCO_SECRET] {
            if let Some(c) = re.captures(line) {
                return format!("{}{}", &c["keep"], self.tag(&c["value"]));
            }
        }
        line.to_string()
    }

    fn mikrotik_line(&self, line: &str, snmp_community: bool) -> String {
        let replace = |re: &Regex, text: &str| re.replace_all(text, |c: &regex::Captures| format!("{}{}", &c["keep"], self.tag(&c["value"]))).into_owned();
        let line = replace(&MIKROTIK_SECRET, line);
        if snmp_community {
            replace(&MIKROTIK_NAME, &line)
        } else {
            line
        }
    }

    /// The configuration with every secret value replaced, line by line.
    pub fn redact(&self, profile: Profile, config: &str) -> String {
        let mut section = String::new();
        let mut out = String::with_capacity(config.len());
        for line in config.lines() {
            let redacted = if profile == Profile::Mikrotik {
                let trimmed = line.trim();
                // a section header (`/snmp community`) opens a section; a terse line carries its own path
                if trimmed.starts_with('/') {
                    section = if trimmed.contains('=') { String::new() } else { trimmed.to_lowercase() };
                }
                let in_snmp = section == "/snmp community" || trimmed.to_lowercase().starts_with("/snmp community ");
                self.mikrotik_line(line, in_snmp)
            } else {
                self.cisco_line(line)
            };
            out.push_str(&redacted);
            out.push('\n');
        }
        out
    }
}

/// The lines change detection reads (neither `Stamp` nor `Noise`).
pub fn significant(config: &str) -> String {
    config.lines().filter(|l| line_kind(l) == LineKind::Config).flat_map(|l| [l, "\n"]).collect()
}

/// The lines diffs show (`Noise` dropped, `Stamp` kept).
pub fn for_diff(config: &str) -> String {
    config.lines().filter(|l| line_kind(l) != LineKind::Noise).flat_map(|l| [l, "\n"]).collect()
}

/// SHA-256 (hex) of the significant lines: equal fingerprints mean no change.
pub fn fingerprint(config: &str) -> String {
    hex::encode(Sha256::digest(significant(config).as_bytes()))
}

/// The installation's redaction key, created on first use. An unreadable stored key is an error,
/// never silently replaced: a new key would make every secret line look changed.
pub async fn redact_key(pool: &SqlitePool) -> Result<Vec<u8>, String> {
    let fresh = crate::secret_box::seal(&hex::encode(rand::random::<[u8; 32]>()));
    sqlx::query("INSERT OR IGNORE INTO system_settings (key, value) VALUES (?, ?)")
        .bind(REDACT_KEY_SETTING)
        .bind(&fresh)
        .execute(pool)
        .await
        .map_err(|e| format!("redaction key not stored: {e}"))?;
    let stored: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind(REDACT_KEY_SETTING)
        .fetch_one(pool)
        .await
        .map_err(|e| format!("redaction key not readable: {e}"))?;
    let plain = crate::secret_box::open(&stored).map_err(|e| format!("redaction key not readable: {e:?}"))?;
    hex::decode(plain.trim()).ok().filter(|k| k.len() == 32).ok_or_else(|| "redaction key malformed".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redactor() -> Redactor {
        Redactor::new(&[7u8; 32])
    }

    #[test]
    fn cisco_secrets_keep_their_keyword_and_lose_their_value() {
        let r = redactor();
        let config = "hostname core-sw\n\
            enable secret 9 $9$abcdefghijkl\n\
            username admin privilege 15 secret 9 $9$zzz\n\
            service password-encryption\n\
            snmp-server community public RO\n\
            snmp-server user omnia grp v3 auth sha AUTHPASS priv aes 128 PRIVPASS\n\
            tacacs-server key 7 0822455D0A16\n\
            \x20key-string 7 1511021F0725\n\
            \x20ip ospf message-digest-key 1 md5 7 045802150C2E\n\
            crypto isakmp key MySharedKey address 0.0.0.0\n\
            \x20ikev1 pre-shared-key *****\n\
            passwd 2KFQnbNIdI.2KYOU encrypted\n\
            interface Gi0/1\n";
        let out = r.redact(Profile::CiscoIos, config);
        for secret in ["$9$abcdefghijkl", "$9$zzz", "public", "AUTHPASS", "PRIVPASS", "0822455D0A16", "1511021F0725", "045802150C2E", "MySharedKey", "2KFQnbNIdI"] {
            assert!(!out.contains(secret), "{secret} left in:\n{out}");
        }
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "hostname core-sw");
        assert_eq!(lines[1], format!("enable secret {}", r.tag("9 $9$abcdefghijkl")));
        assert!(lines[2].starts_with("username admin privilege 15 secret <redacted:"));
        assert_eq!(lines[3], "service password-encryption", "a keyword inside another token is no secret");
        assert!(lines[5].starts_with("snmp-server user <redacted:"));
        assert!(lines[7].starts_with(" key-string <redacted:"), "indentation kept");
        assert_eq!(lines[12], "interface Gi0/1");
        // a changed secret is a changed tag; the same secret the same tag
        assert_ne!(r.tag("9 $9$abc"), r.tag("9 $9$abd"));
        assert_eq!(r.tag("x"), r.tag("x"));
        assert_ne!(Redactor::new(&[8u8; 32]).tag("x"), r.tag("x"), "keyed per installation");
        assert_eq!(r.tag("public").len(), "<redacted:12345678>".len());
    }

    #[test]
    fn mikrotik_values_are_redacted_token_by_token() {
        let r = redactor();
        let config = "# 2026-11-18 11:53:00 by RouterOS 7.16\n\
            /interface wireguard add listen-port=13231 name=wg0 private-key=\"aGVsbG8gd29ybGQ=\"\n\
            /ppp secret add name=bob password=\"s3 cret\" profile=default\n\
            /interface wifi security add authentication-types=wpa2-psk name=sec1 passphrase=wifipass\n\
            /snmp community set [ find default=yes ] name=publicx\n\
            /snmp community\n\
            add name=othercomm authentication-password=apw\n\
            /ip address add address=10.0.0.1/24 interface=ether1\n";
        let out = r.redact(Profile::Mikrotik, config);
        for secret in ["aGVsbG8gd29ybGQ", "s3 cret", "wifipass", "publicx", "othercomm", "apw"] {
            assert!(!out.contains(secret), "{secret} left in:\n{out}");
        }
        assert!(out.contains("name=wg0"), "names outside /snmp community stay");
        assert!(out.contains("name=bob password=<redacted:"));
        assert!(out.contains(" profile=default"), "the rest of the line stays");
        assert!(out.contains("/ip address add address=10.0.0.1/24 interface=ether1"));
    }

    #[test]
    fn volatile_lines_do_not_change_the_fingerprint() {
        let v1 = "Building configuration...\n\nCurrent configuration : 1234 bytes\n! Last configuration change at 10:00:00 UTC Mon Nov 17 2026 by admin\n! NVRAM config last updated at 10:01:00 UTC Mon Nov 17 2026 by admin\nhostname r1\nntp clock-period 17179869\n";
        let v2 = "Building configuration...\n\nCurrent configuration : 1240 bytes\n! Last configuration change at 11:00:00 UTC Tue Nov 18 2026 by bob\n! NVRAM config last updated at 11:01:00 UTC Tue Nov 18 2026 by bob\nhostname r1\nntp clock-period 17179870\n";
        assert_eq!(fingerprint(v1), fingerprint(v2));
        assert_ne!(fingerprint(v1), fingerprint(&v2.replace("hostname r1", "hostname r2")));
        // diffs keep who/when, drop the noise
        let shown = for_diff(v2);
        assert!(shown.contains("by bob") && !shown.contains("clock-period") && !shown.contains("1240 bytes"));
        assert_eq!(line_kind(": Written by enable_15 at 10:22:33.123 UTC Mon Nov 17 2026"), LineKind::Stamp);
        assert_eq!(line_kind("Cryptochecksum:0a1b2c3d"), LineKind::Noise);
        assert_eq!(line_kind("!Time: Tue Nov 18 11:53:00 2026"), LineKind::Noise);
        assert_eq!(line_kind("# nov/18/2026 11:53:00 by RouterOS 6.49"), LineKind::Noise);
        assert_eq!(line_kind("hostname r1"), LineKind::Config);
    }

    #[test]
    fn device_output_becomes_plain_text() {
        let raw = "\r\n\x1b[2J\x1b[1;1Hhostname r1  \r\ninterface Gi0/1\x07\r\n\tdescription up\r\n\r\n";
        assert_eq!(clean(raw), "hostname r1\ninterface Gi0/1\n\tdescription up\n");
        assert_eq!(clean("\n\n"), "");
    }
}
