// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Settings shared with the Python backend (`src/core/config.py`), resolved the same way:
//! environment variable first, then the project's `.env`, then the default.

use std::collections::HashMap;
use std::net::{AddrParseError, SocketAddr};
use std::path::{Path, PathBuf};

/// Public address of Omnia (browsers, agents and probes connect here).
const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:8000";
const LISTEN_ADDR_ENV: &str = "OMNIA_GATEWAY_ADDR";

/// The address the server listens on: `OMNIA_GATEWAY_ADDR`, else 0.0.0.0:8000.
pub fn listen_addr() -> Result<SocketAddr, AddrParseError> {
    std::env::var(LISTEN_ADDR_ENV).unwrap_or_else(|_| DEFAULT_LISTEN_ADDR.to_string()).parse()
}

const DEFAULT_DB_PATH: &str = "data/omnia_database.db";
/// Minimum length of the shared `AGENT_TOKEN`; a shorter one is not used (security test 2026-11-17, B13).
pub const AGENT_TOKEN_MIN_LEN: usize = 32;
const DEFAULT_WOL_BROADCAST: &str = "255.255.255.255:9";
/// Reverse proxies whose `X-Forwarded-For` Omnia believes (`firewall::parse_trusted_proxies`).
pub const TRUSTED_PROXY_ENV: &str = "OMNIA_TRUSTED_PROXY";

#[derive(Debug, Clone)]
pub struct Settings {
    pub project_root: PathBuf,
    pub db_path: PathBuf,
    /// Shared secret for remote agents and probes (X-Server-Token or Bearer); empty disables it.
    pub agent_token: String,
    /// Other browser origins allowed to read the API with credentials (`CORS_ORIGINS`, comma
    /// separated `http(s)://host[:port]`). Empty by default: only the page Omnia serves itself
    /// (security test 2026-11-17, M5). Writes that carry the session cookie are accepted from the
    /// same origin only, whatever is listed here (`csrf.rs`).
    pub cors_origins: Vec<String>,
    /// Static frontend (`WEB_DIR`, default `frontend`); logos and other runtime assets are written under it.
    pub web_dir: PathBuf,
    /// `OMNIA_PROFILE=lite`, opt-in low-memory mode: a smaller malware hash list
    /// (`malware_engine::HASH_CAP_LITE`) and no Isolation Forest in the anomaly detector (statistics only).
    pub lite: bool,
    /// Where Wake-on-LAN magic packets go (`WOL_BROADCAST_ADDR`, "host:port"); the default is
    /// Python's limited broadcast, the tests point it at a loopback listener.
    pub wol_broadcast: String,
    /// `OMNIA_LOCAL_CONSOLE=trusted`: requests made on this machine (loopback, no proxy headers)
    /// skip the login, as they always did before. Off by default: every request needs a session,
    /// and a lost password is recovered with `omnia_backend_rust reset-admin` on the machine.
    pub local_console_trusted: bool,
}

impl Settings {
    /// `OMNIA_PROJECT_ROOT` overrides the root; by default it is the parent of `backend/`, the repository root.
    pub fn load() -> Self {
        let project_root = std::env::var("OMNIA_PROJECT_ROOT").map(PathBuf::from).unwrap_or_else(|_| default_project_root());
        let dotenv = read_dotenv(&project_root.join(".env"));
        let get = |name: &str| std::env::var(name).ok().or_else(|| dotenv.get(name).cloned());

        let db_path = PathBuf::from(get("DB_PATH").unwrap_or_else(|| DEFAULT_DB_PATH.to_string()));
        let db_path = if db_path.is_absolute() { db_path } else { project_root.join(db_path) };
        let cors_origins = parse_cors_origins(&get("CORS_ORIGINS").unwrap_or_default());
        let web_dir = PathBuf::from(get("WEB_DIR").unwrap_or_else(|| "frontend".to_string()));
        let web_dir = if web_dir.is_absolute() { web_dir } else { project_root.join(web_dir) };
        let lite = get("OMNIA_PROFILE").is_some_and(|p| p.trim().eq_ignore_ascii_case("lite"));
        let wol_broadcast = get("WOL_BROADCAST_ADDR").unwrap_or_else(|| DEFAULT_WOL_BROADCAST.to_string());
        let local_console_trusted = get("OMNIA_LOCAL_CONSOLE").is_some_and(|v| v.trim().eq_ignore_ascii_case("trusted"));
        // reverse proxies whose X-Forwarded-For is believed: kept by `firewall` (process-wide, its
        // `client_ip` has no app context); unset, the header is ignored
        crate::firewall::set_trusted_proxies(&get(TRUSTED_PROXY_ENV).unwrap_or_default());
        let agent_token = usable_agent_token(get("AGENT_TOKEN").unwrap_or_default());
        Self { project_root, db_path, agent_token, cors_origins, web_dir, lite, wol_broadcast, local_console_trusted }
    }
}

/// `CORS_ORIGINS`: the http(s) origins listed; `*` and anything that is not an origin are left
/// out with a warning (an empty list means the same origin only, never "any origin").
pub fn parse_cors_origins(spec: &str) -> Vec<String> {
    let mut origins = Vec::new();
    for entry in spec.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let parsed = url::Url::parse(entry).ok().filter(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some());
        match parsed {
            Some(url) => origins.push(url.origin().ascii_serialization()),
            None => tracing::warn!("CORS_ORIGINS: '{entry}' is not an http(s) origin, ignored"),
        }
    }
    origins
}

/// The shared agent token, or "" (feature off) when it is shorter than [`AGENT_TOKEN_MIN_LEN`].
pub fn usable_agent_token(token: String) -> String {
    let token = token.trim().to_string();
    if !token.is_empty() && token.chars().count() < AGENT_TOKEN_MIN_LEN {
        tracing::warn!(
            "AGENT_TOKEN is shorter than {AGENT_TOKEN_MIN_LEN} characters: the shared agent token is switched off \
             (server agents and edge probes are refused). Set a longer random token, e.g. `openssl rand -hex 32`."
        );
        return String::new();
    }
    token
}

/// The repository the binary was built from (parent of `backend/`): the root on Linux, and on
/// Windows/macOS too while that checkout exists (development builds, `cargo test`).
fn build_tree_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap_or(Path::new(".")).to_path_buf()
}

#[cfg(not(any(windows, target_os = "macos")))]
fn default_project_root() -> PathBuf {
    build_tree_root()
}

/// Installed copies on Windows/macOS (no build checkout on the machine): the per-OS folder that
/// the installer fills (frontend, rules) and where `data/`, `logs/` and `.env` live.
#[cfg(any(windows, target_os = "macos"))]
fn default_project_root() -> PathBuf {
    let tree = build_tree_root();
    if tree.join("backend").join("Cargo.toml").is_file() {
        return tree;
    }
    installed_root()
}

/// `%ProgramData%\Omnia` (`C:\ProgramData\Omnia` when the variable is missing).
#[cfg(windows)]
fn installed_root() -> PathBuf {
    std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData")).join("Omnia")
}

#[cfg(target_os = "macos")]
fn installed_root() -> PathBuf {
    PathBuf::from("/Library/Application Support/Omnia")
}

fn read_dotenv(path: &Path) -> HashMap<String, String> {
    dotenvy::from_path_iter(path)
        .map(|entries| entries.filter_map(Result::ok).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cors_origins_are_none_by_default_and_never_a_wildcard() {
        assert!(parse_cors_origins("").is_empty());
        assert!(parse_cors_origins("*").is_empty());
        assert_eq!(
            parse_cors_origins(" https://omnia.example , http://192.0.2.4:8080/, *, null, file:///x, ftp://a"),
            ["https://omnia.example", "http://192.0.2.4:8080"]
        );
    }

    #[test]
    fn a_short_agent_token_switches_the_feature_off() {
        assert_eq!(usable_agent_token(String::new()), "");
        assert_eq!(usable_agent_token("s3cret".into()), "");
        assert_eq!(usable_agent_token("a".repeat(31)), "");
        assert_eq!(usable_agent_token(format!(" {} ", "a".repeat(32))), "a".repeat(32));
    }
}
