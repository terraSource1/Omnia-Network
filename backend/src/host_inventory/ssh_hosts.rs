// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The SSH hosts an Admin added (part A): validation, the pinned host key and its states, and
//! Omnia's known_hosts file written from the accepted keys only.
//!
//! Host key states: `unknown` (never read), `awaiting_acceptance` (read by "Test connection", not
//! yet accepted), `pinned` (accepted; collections run), `changed` (the server now shows another
//! key: nothing is collected until an Admin accepts the new one).

use super::ssh::{self, HostKey, SshError};
use crate::endpoint_agents::clean_text;
use serde_json::{Map, Value};
use sqlx::{Row, SqlitePool};
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};

/// Hosts at most (Lite halves it).
pub const MAX_HOSTS: i64 = 500;
pub const DEFAULT_PORT: u16 = 22;
pub const AUTH_KEY: &str = "key";
pub const AUTH_PASSWORD: &str = "password";
const NAME_MAX: usize = 80;
const ADDRESS_MAX: usize = 253;
const USER_MAX: usize = 32;
const PASSWORD_MAX: usize = 256;

pub fn max_hosts(lite: bool) -> i64 {
    if lite {
        MAX_HOSTS / 2
    } else {
        MAX_HOSTS
    }
}

fn valid_hostname(address: &str) -> bool {
    address.split('.').all(|label| !label.is_empty() && label.len() <= 63 && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
}

/// An IPv4/IPv6 address (an IPv6 zone like `%eth0` allowed) or a host name; nothing ssh could
/// read as an option, no brackets, no user part, no spaces. Checked by `ssh::SAFE_HOST`, then stricter.
pub fn valid_address(address: &str) -> bool {
    if address.is_empty() || address.len() > ADDRESS_MAX || address.starts_with('-') || !ssh::SAFE_HOST.is_match(address) {
        return false;
    }
    if address.contains(['[', ']']) {
        return false;
    }
    if address.contains(':') {
        let (ip, zone) = address.split_once('%').unwrap_or((address, "eth"));
        return ip.parse::<Ipv6Addr>().is_ok() && !zone.is_empty() && zone.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-');
    }
    !address.contains('%') && (address.parse::<IpAddr>().is_ok() || valid_hostname(address))
}

/// A login name: the `ssh::SAFE_USER` rule, at most 32 characters. `root` is refused: the commands
/// need no privileges, and a root key on Omnia would hand every server to whoever takes Omnia.
pub fn check_username(user: &str) -> Result<(), &'static str> {
    if user.is_empty() || user.len() > USER_MAX || !ssh::SAFE_USER.is_match(user) {
        return Err("invalid_username");
    }
    if user == "root" {
        return Err("root_not_allowed");
    }
    Ok(())
}

#[derive(Debug, PartialEq)]
pub struct HostInput {
    pub name: String,
    pub address: String,
    pub port: u16,
    pub username: String,
    pub auth: &'static str,
    /// None keeps the stored password (or stores none for key authentication).
    pub password: Option<String>,
    pub enabled: bool,
    /// The address this server sees Omnia from: None keeps the stored one (the field was not
    /// sent), `Some(None)` clears it (the installation's default applies).
    pub from: Option<Option<String>>,
}

/// Validates a host as an Admin typed it. `password_stored`: whether the host already has one
/// (None when creating).
pub fn parse_host(map: &Map<String, Value>, password_stored: Option<bool>) -> Result<HostInput, &'static str> {
    let text = |key: &str| map.get(key).and_then(Value::as_str).unwrap_or("").trim().to_string();
    let address = text("address");
    if !valid_address(&address) {
        return Err("invalid_address");
    }
    let name = clean_text(&text("name"), NAME_MAX);
    let name = if name.is_empty() { address.clone() } else { name };
    let port = match map.get("port") {
        None | Some(Value::Null) => DEFAULT_PORT,
        Some(v) => v.as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0).ok_or("invalid_port")?,
    };
    let username = text("username");
    check_username(&username)?;
    let auth = match map.get("auth") {
        None | Some(Value::Null) => AUTH_KEY,
        Some(Value::String(s)) if s == AUTH_KEY => AUTH_KEY,
        Some(Value::String(s)) if s == AUTH_PASSWORD => AUTH_PASSWORD,
        Some(_) => return Err("invalid_auth"),
    };
    // the password is kept exactly as typed (spaces included); key authentication stores none
    let password = map.get("password").and_then(Value::as_str).filter(|p| !p.is_empty() && auth == AUTH_PASSWORD).map(str::to_string);
    if auth == AUTH_PASSWORD && password.is_none() && password_stored != Some(true) {
        return Err("password_required");
    }
    if password.as_ref().is_some_and(|p| p.chars().count() > PASSWORD_MAX || p.contains(['\r', '\n', '\0'])) {
        return Err("invalid_password");
    }
    let enabled = match map.get("enabled") {
        None => true,
        Some(v) => v.as_bool().ok_or("invalid_enabled")?,
    };
    let from = match map.get("from") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(s)) if s.trim().is_empty() => Some(None),
        Some(Value::String(s)) => Some(Some(super::onboarding::parse_from(s)?)),
        Some(_) => return Err("invalid_from"),
    };
    Ok(HostInput { name, address, port, username, auth, password, enabled, from })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    Unknown,
    AwaitingAcceptance,
    Pinned,
    Changed,
}

impl KeyState {
    pub fn code(self) -> &'static str {
        match self {
            KeyState::Unknown => "unknown",
            KeyState::AwaitingAcceptance => "awaiting_acceptance",
            KeyState::Pinned => "pinned",
            KeyState::Changed => "changed",
        }
    }
}

/// The accepted key and the one waiting for an Admin.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostKeys {
    pub pinned: Option<HostKey>,
    pub pending: Option<HostKey>,
}

impl HostKeys {
    pub fn state(&self) -> KeyState {
        match (&self.pinned, &self.pending) {
            (None, None) => KeyState::Unknown,
            (None, Some(_)) => KeyState::AwaitingAcceptance,
            (Some(_), None) => KeyState::Pinned,
            (Some(_), Some(_)) => KeyState::Changed,
        }
    }

    /// After reading the server's keys (`seen`, preferred first): the pinned key among them
    /// clears any pending one; otherwise the preferred key waits for an Admin.
    pub fn observe(&self, seen: &[HostKey]) -> HostKeys {
        let Some(first) = seen.first() else { return self.clone() };
        let pending = match &self.pinned {
            Some(pinned) if seen.contains(pinned) => None,
            _ => Some(first.clone()),
        };
        HostKeys { pinned: self.pinned.clone(), pending }
    }

    /// An Admin accepts the waiting key, naming the fingerprint they were shown: a key that
    /// changed again in between is not accepted by mistake.
    pub fn accept(&self, sha256: &str) -> Result<HostKeys, &'static str> {
        let pending = self.pending.as_ref().ok_or("no_pending_key")?;
        if pending.sha256 != sha256.trim() {
            return Err("fingerprint_mismatch");
        }
        Ok(HostKeys { pinned: Some(pending.clone()), pending: None })
    }

    /// Whether a collection may connect: only with an accepted key and nothing waiting.
    pub fn may_collect(&self) -> Result<(), SshError> {
        match self.state() {
            KeyState::Pinned => Ok(()),
            KeyState::Changed => Err(SshError::HostKeyChanged),
            KeyState::Unknown | KeyState::AwaitingAcceptance => Err(SshError::HostKeyUnknown),
        }
    }
}

/// One stored host (never the password itself).
#[derive(Debug, Clone)]
pub struct Host {
    pub id: i64,
    pub name: String,
    pub address: String,
    pub port: u16,
    pub username: String,
    pub auth: String,
    pub password_sealed: Option<String>,
    pub keys: HostKeys,
}

fn key_column(row: &sqlx::sqlite::SqliteRow, column: &str) -> Option<HostKey> {
    let line: Option<String> = row.get(column);
    let key = line.as_deref().and_then(HostKey::from_line);
    if line.is_some() && key.is_none() {
        tracing::warn!("ssh inventory: stored {column} not readable, ignored");
    }
    key
}

pub async fn load(pool: &SqlitePool, id: i64) -> Result<Option<Host>, sqlx::Error> {
    let row = sqlx::query("SELECT id, name, address, port, username, auth, password_sealed, host_key, pending_host_key FROM ssh_hosts WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|row| Host {
        id: row.get("id"),
        name: row.get("name"),
        address: row.get("address"),
        port: u16::try_from(row.get::<i64, _>("port")).unwrap_or(DEFAULT_PORT),
        username: row.get("username"),
        auth: row.get("auth"),
        password_sealed: row.get("password_sealed"),
        keys: HostKeys { pinned: key_column(&row, "host_key"), pending: key_column(&row, "pending_host_key") },
    }))
}

/// Stores `keys` only if the host still has the address, port and keys of `before` (the row read
/// before a keyscan or an acceptance): a concurrent accept, test or edit is never overwritten.
/// `Ok(false)`: the row changed meanwhile and nothing was stored.
pub async fn store_keys(pool: &SqlitePool, before: &Host, keys: &HostKeys) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE ssh_hosts SET host_key = ?, host_key_sha256 = ?, pending_host_key = ?, pending_host_key_sha256 = ? \
         WHERE id = ? AND address = ? AND port = ? AND host_key IS ? AND pending_host_key IS ?",
    )
    .bind(keys.pinned.as_ref().map(HostKey::line))
    .bind(keys.pinned.as_ref().map(|k| k.sha256.clone()))
    .bind(keys.pending.as_ref().map(HostKey::line))
    .bind(keys.pending.as_ref().map(|k| k.sha256.clone()))
    .bind(before.id)
    .bind(&before.address)
    .bind(i64::from(before.port))
    .bind(before.keys.pinned.as_ref().map(HostKey::line))
    .bind(before.keys.pending.as_ref().map(HostKey::line))
    .execute(pool)
    .await
    .map(|r| r.rows_affected() == 1)
}

/// The known_hosts text: one line per accepted key, under the host's alias.
pub fn known_hosts_text(pinned: &[(i64, HostKey)]) -> String {
    pinned.iter().map(|(id, key)| format!("{} {}\n", ssh::host_alias(*id), key.line())).collect()
}

static KNOWN_HOSTS_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Writes `data/ssh_inventory/known_hosts` from the accepted keys (temporary file, then rename:
/// a running ssh reads the old or the new file, never half of one). `Ok(Err)`: the file could not
/// be written.
pub async fn write_known_hosts(pool: &SqlitePool, project_root: &Path) -> Result<Result<PathBuf, SshError>, sqlx::Error> {
    let _guard = KNOWN_HOSTS_LOCK.lock().await;
    let rows: Vec<(i64, String)> = sqlx::query_as("SELECT id, host_key FROM ssh_hosts WHERE host_key IS NOT NULL ORDER BY id").fetch_all(pool).await?;
    let pinned: Vec<(i64, HostKey)> = rows.iter().filter_map(|(id, line)| Some((*id, HostKey::from_line(line)?))).collect();
    let path = ssh::known_hosts_path(project_root);
    let written = (|| -> std::io::Result<()> {
        let dir = path.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(dir)?;
        let temporary = path.with_extension("tmp");
        std::fs::write(&temporary, known_hosts_text(&pinned))?;
        std::fs::rename(&temporary, &path)
    })();
    Ok(match written {
        Ok(()) => Ok(path),
        Err(e) => {
            tracing::error!("ssh inventory: {} not written: {e}", path.display());
            Err(SshError::LocalError)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_inventory::ssh::tests::ed25519_b64;
    use serde_json::json;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    fn key(fill: u8) -> HostKey {
        HostKey::parse("ssh-ed25519", &ed25519_b64(fill)).unwrap()
    }

    #[test]
    fn addresses_and_users_are_validated_before_anything_runs() {
        for ok in ["192.168.1.10", "srv-db.local", "db_01", "fe80::1%eth0", "2001:db8::5", "localhost"] {
            assert!(valid_address(ok), "{ok}");
        }
        for bad in ["", "-oProxyCommand=touch /tmp/x", "a b", "[::1]", "root@srv", "srv;id", "srv/x", "1.2.3.4%eth0", "fe80::1%", "a..b", &"a".repeat(254)] {
            assert!(!valid_address(bad), "{bad}");
        }
        assert_eq!(check_username("omnia-ro"), Ok(()));
        assert_eq!(check_username("root"), Err("root_not_allowed"));
        assert_eq!(check_username("-oProxyCommand"), Err("invalid_username"));
        assert_eq!(check_username("a@b"), Err("invalid_username"));
        assert_eq!(check_username(&"u".repeat(33)), Err("invalid_username"));
    }

    #[test]
    fn host_input_is_validated() {
        let ok = parse_host(&map(json!({ "address": "10.0.0.5", "username": "omnia" })), None).unwrap();
        assert_eq!((ok.name.as_str(), ok.port, ok.auth, ok.password, ok.enabled), ("10.0.0.5", 22, "key", None, true));
        // a password typed for key authentication is not stored
        assert_eq!(parse_host(&map(json!({ "address": "h", "username": "u", "password": "p" })), None).unwrap().password, None);
        let pw = parse_host(&map(json!({ "address": "h", "username": "u", "auth": "password", "password": " p w " })), None).unwrap();
        assert_eq!(pw.password.as_deref(), Some(" p w "));
        assert_eq!(parse_host(&map(json!({ "address": "h", "username": "u", "auth": "password" })), None), Err("password_required"));
        assert!(parse_host(&map(json!({ "address": "h", "username": "u", "auth": "password" })), Some(true)).unwrap().password.is_none());
        assert_eq!(parse_host(&map(json!({ "address": "h", "username": "u", "auth": "password" })), Some(false)), Err("password_required"));
        assert_eq!(parse_host(&map(json!({ "address": "h", "username": "u", "auth": "otp" })), None), Err("invalid_auth"));
        assert_eq!(parse_host(&map(json!({ "address": "h", "username": "u", "port": 0 })), None), Err("invalid_port"));
        assert_eq!(parse_host(&map(json!({ "address": "h", "username": "u", "port": "22" })), None), Err("invalid_port"));
        assert_eq!(parse_host(&map(json!({ "address": "h x", "username": "u" })), None), Err("invalid_address"));
        assert_eq!(parse_host(&map(json!({ "address": "h", "username": "root" })), None), Err("root_not_allowed"));
        let multiline = json!({ "address": "h", "username": "u", "auth": "password", "password": "a\nb" });
        assert_eq!(parse_host(&map(multiline), None), Err("invalid_password"));
        assert_eq!(parse_host(&map(json!({ "address": "h", "username": "u", "enabled": "yes" })), None), Err("invalid_enabled"));
        // the address the server sees Omnia from: absent keeps, empty clears, anything else is checked
        assert_eq!(ok.from, None);
        let from = |v: Value| parse_host(&map(json!({ "address": "h", "username": "u", "from": v })), None).map(|h| h.from);
        assert_eq!(from(json!(" 192.168.122.1, 10.8.0.0/24 ")), Ok(Some(Some("192.168.122.1,10.8.0.0/24".into()))));
        assert_eq!(from(json!("")), Ok(Some(None)));
        assert_eq!(from(Value::Null), Ok(Some(None)));
        assert_eq!(from(json!("10.0.0.1\" ssh-rsa")), Err("invalid_from"));
        assert_eq!(from(json!(["10.0.0.1"])), Err("invalid_from"));
        let named = parse_host(&map(json!({ "address": "h", "username": "u", "name": " DB\u{7}  server " })), None).unwrap();
        assert_eq!(named.name, "DB  server");
    }

    #[test]
    fn host_key_states_never_trust_a_key_without_an_admin() {
        let (a, b) = (key(1), key(2));
        let fresh = HostKeys::default();
        assert_eq!((fresh.state(), fresh.may_collect()), (KeyState::Unknown, Err(SshError::HostKeyUnknown)));
        // reading nothing changes nothing
        assert_eq!(fresh.observe(&[]), fresh);

        // first read: waits, nothing is collected
        let read = fresh.observe(&[a.clone()]);
        assert_eq!((read.state(), read.may_collect()), (KeyState::AwaitingAcceptance, Err(SshError::HostKeyUnknown)));
        assert_eq!(read.accept("SHA256:somethingelse"), Err("fingerprint_mismatch"));
        let pinned = read.accept(&format!(" {} ", a.sha256)).unwrap();
        assert_eq!((pinned.state(), pinned.may_collect()), (KeyState::Pinned, Ok(())));
        assert_eq!(pinned.accept(&a.sha256), Err("no_pending_key"));

        // the same key again (also among other types): still pinned
        assert_eq!(pinned.observe(&[b.clone(), a.clone()]), pinned);
        // another key: changed, collections stop until an Admin accepts it
        let changed = pinned.observe(&[b.clone()]);
        assert_eq!((changed.state(), changed.may_collect()), (KeyState::Changed, Err(SshError::HostKeyChanged)));
        assert_eq!(changed.pinned, Some(a.clone()), "the old key stays pinned meanwhile");
        // the server went back to the pinned key: the warning clears by itself
        assert_eq!(changed.observe(&[a.clone()]), pinned);
        let repinned = changed.accept(&b.sha256).unwrap();
        assert_eq!((repinned.pinned, repinned.pending), (Some(b), None));
    }

    #[test]
    fn known_hosts_holds_only_accepted_keys_under_their_alias() {
        let text = known_hosts_text(&[(3, key(1)), (12, key(2))]);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], format!("omnia-ssh-3 ssh-ed25519 {}", ed25519_b64(1)));
        assert!(lines[1].starts_with("omnia-ssh-12 ssh-ed25519 "));
        assert_eq!(known_hosts_text(&[]), "");
    }
}
