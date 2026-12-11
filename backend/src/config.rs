// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Settings shared with the Python backend (`src/core/config.py`), resolved the same way:
//! environment variable first, then the project's `.env`, then the default.

use std::collections::HashMap;
use std::net::{AddrParseError, SocketAddr};
use std::path::{Path, PathBuf};

/// Public address of Omnia (browsers, agents and probes connect here).
/// Loopback unless the operator chooses another address (`OMNIA_GATEWAY_ADDR`, or `gateway_addr` in the config file).
pub const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:8000";
/// What every version before 0.3.0 listened on when nothing was set: an install upgraded from one
/// keeps it (ADR 0001, section 2) until the operator sets `gateway_addr`.
pub const LEGACY_LISTEN_ADDR: &str = "0.0.0.0:8000";
const LISTEN_ADDR_ENV: &str = "OMNIA_GATEWAY_ADDR";

/// The address chosen at startup ([`set_listen_addr`]), for the callers that ask later.
static EFFECTIVE_LISTEN: std::sync::OnceLock<SocketAddr> = std::sync::OnceLock::new();

/// The address the server listens on: the one chosen at startup; before that (and in tools that
/// never start the server) `OMNIA_GATEWAY_ADDR` from the environment or the project's `.env`,
/// else 127.0.0.1:8000.
pub fn listen_addr() -> Result<SocketAddr, AddrParseError> {
    if let Some(addr) = EFFECTIVE_LISTEN.get() {
        return Ok(*addr);
    }
    listen_addr_from(explicit_listen_addr().as_deref())
}

/// `OMNIA_GATEWAY_ADDR` as the operator set it: the environment (the config file's
/// `gateway_addr` included, applied to it at start), else the project's `.env`. None when unset.
pub fn explicit_listen_addr() -> Option<String> {
    explicit_listen_addr_in(std::env::var(LISTEN_ADDR_ENV).ok(), &project_root())
}

fn explicit_listen_addr_in(from_env: Option<String>, root: &Path) -> Option<String> {
    let value = from_env.or_else(|| read_dotenv(&root.join(".env")).get(LISTEN_ADDR_ENV).cloned());
    value.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

/// Where the server listens: an explicit address always wins; without one, the default the
/// database recorded (`good_neighbour`: 0.0.0.0:8000 for an install upgraded from before 0.3.0,
/// 127.0.0.1:8000 for a fresh one); nothing recorded means loopback. The flag says that the
/// legacy all-interfaces default was chosen, so the caller warns the operator.
pub fn choose_listen_addr(explicit: Option<&str>, recorded_default: Option<&str>) -> Result<(SocketAddr, bool), AddrParseError> {
    if let Some(addr) = explicit.map(str::trim).filter(|v| !v.is_empty()) {
        return Ok((addr.parse()?, false));
    }
    let legacy = recorded_default.map(str::trim) == Some(LEGACY_LISTEN_ADDR);
    let addr = if legacy { LEGACY_LISTEN_ADDR } else { DEFAULT_LISTEN_ADDR };
    Ok((addr.parse()?, legacy))
}

/// Fixes the address [`listen_addr`] answers for the rest of the process (once, at startup).
pub fn set_listen_addr(addr: SocketAddr) {
    let _ = EFFECTIVE_LISTEN.set(addr);
}

fn listen_addr_from(value: Option<&str>) -> Result<SocketAddr, AddrParseError> {
    value.map(str::trim).filter(|v| !v.is_empty()).unwrap_or(DEFAULT_LISTEN_ADDR).parse()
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
}

impl Settings {
    /// `OMNIA_PROJECT_ROOT` overrides the root; by default it is the parent of `backend/`, the repository root.
    pub fn load() -> Self {
        let project_root = project_root();
        let dotenv = read_dotenv(&project_root.join(".env"));
        let get = |name: &str| std::env::var(name).ok().or_else(|| dotenv.get(name).cloned());

        let db_path = PathBuf::from(get("DB_PATH").unwrap_or_else(|| DEFAULT_DB_PATH.to_string()));
        let db_path = if db_path.is_absolute() { db_path } else { project_root.join(db_path) };
        let cors_origins = parse_cors_origins(&get("CORS_ORIGINS").unwrap_or_default());
        let web_dir = PathBuf::from(get("WEB_DIR").unwrap_or_else(|| "frontend".to_string()));
        let web_dir = if web_dir.is_absolute() { web_dir } else { project_root.join(web_dir) };
        let lite = get("OMNIA_PROFILE").is_some_and(|p| p.trim().eq_ignore_ascii_case("lite"));
        let wol_broadcast = get("WOL_BROADCAST_ADDR").unwrap_or_else(|| DEFAULT_WOL_BROADCAST.to_string());
        // loopback is never an implicit admin (ADR 0001, section 8): the old switch is ignored
        if get("OMNIA_LOCAL_CONSOLE").is_some_and(|v| !v.trim().is_empty()) {
            tracing::warn!("OMNIA_LOCAL_CONSOLE is no longer supported and is ignored: loopback needs a login like any client; a lost password is recovered with `omnia_backend_rust reset-admin`");
        }
        // reverse proxies whose X-Forwarded-For is believed: kept by `firewall` (process-wide, its
        // `client_ip` has no app context); unset, the header is ignored
        crate::firewall::set_trusted_proxies(&get(TRUSTED_PROXY_ENV).unwrap_or_default());
        let agent_token = usable_agent_token(get("AGENT_TOKEN").unwrap_or_default());
        Self { project_root, db_path, agent_token, cors_origins, web_dir, lite, wol_broadcast }
    }
}

/// `OMNIA_PROJECT_ROOT`, else the default root of this system.
fn project_root() -> PathBuf {
    std::env::var("OMNIA_PROJECT_ROOT").map(PathBuf::from).unwrap_or_else(|_| default_project_root())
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
    let exe_dir = std::env::current_exe().ok().and_then(|exe| exe.parent().map(Path::to_path_buf));
    linux_root(exe_dir.as_deref(), build_tree_root())
}

/// A release package unzipped anywhere holds the binary next to `frontend/` and `backend/rules/`:
/// that folder is the root. Otherwise (development build in `backend/target/...`) the build tree.
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn linux_root(exe_dir: Option<&Path>, build_tree: PathBuf) -> PathBuf {
    match exe_dir {
        Some(dir) if dir.join("frontend").is_dir() && dir.join("backend").join("rules").is_dir() => dir.to_path_buf(),
        _ => build_tree,
    }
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
    fn an_unzipped_release_package_is_its_own_root_and_a_dev_build_keeps_the_build_tree() {
        let pkg = std::env::temp_dir().join(format!("omnia-root-test-{}", std::process::id()));
        let tree = PathBuf::from("/build/tree");
        std::fs::create_dir_all(pkg.join("frontend")).unwrap();
        // frontend/ alone is not enough: the rules must be there too
        assert_eq!(linux_root(Some(&pkg), tree.clone()), tree);
        std::fs::create_dir_all(pkg.join("backend").join("rules")).unwrap();
        assert_eq!(linux_root(Some(&pkg), tree.clone()), pkg);
        assert_eq!(linux_root(Some(&pkg.join("backend")), tree.clone()), tree);
        assert_eq!(linux_root(None, tree.clone()), tree);
        std::fs::remove_dir_all(&pkg).unwrap();
    }

    #[test]
    fn the_compiled_default_listens_on_loopback_only() {
        let default = listen_addr_from(None).unwrap();
        assert!(default.ip().is_loopback() && default.port() == 8000, "{default}");
        assert_eq!(listen_addr_from(Some("")).unwrap(), default);
        assert_eq!(listen_addr_from(Some("0.0.0.0:8000")).unwrap().to_string(), "0.0.0.0:8000");
        assert!(listen_addr_from(Some("nonsense")).is_err());
    }

    #[test]
    fn an_explicit_address_wins_and_only_an_upgraded_install_keeps_all_interfaces() {
        let pick = |explicit, recorded| choose_listen_addr(explicit, recorded).map(|(a, legacy)| (a.to_string(), legacy));
        // fresh install, or nothing recorded: loopback
        assert_eq!(pick(None, Some(DEFAULT_LISTEN_ADDR)).unwrap(), ("127.0.0.1:8000".into(), false));
        assert_eq!(pick(None, None).unwrap(), ("127.0.0.1:8000".into(), false));
        assert_eq!(pick(Some("  "), Some("garbage")).unwrap(), ("127.0.0.1:8000".into(), false));
        // an install upgraded from before 0.3.0: the old default, with the warning flag
        assert_eq!(pick(None, Some(LEGACY_LISTEN_ADDR)).unwrap(), ("0.0.0.0:8000".into(), true));
        // an explicit address always wins, whatever was recorded
        assert_eq!(pick(Some("127.0.0.1:8904"), Some(LEGACY_LISTEN_ADDR)).unwrap(), ("127.0.0.1:8904".into(), false));
        assert_eq!(pick(Some("0.0.0.0:9000"), Some(DEFAULT_LISTEN_ADDR)).unwrap(), ("0.0.0.0:9000".into(), false));
        assert!(pick(Some("nonsense"), Some(LEGACY_LISTEN_ADDR)).is_err(), "a bad explicit address stops the start");
    }

    #[test]
    fn the_listen_address_in_the_project_env_file_is_read() {
        let dir = std::env::temp_dir().join(format!("omnia-listen-dotenv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".env"), "OMNIA_GATEWAY_ADDR=192.0.2.10:8443\n").unwrap();
        assert_eq!(explicit_listen_addr_in(None, &dir).as_deref(), Some("192.0.2.10:8443"));
        assert_eq!(explicit_listen_addr_in(Some("127.0.0.1:8904".into()), &dir).as_deref(), Some("127.0.0.1:8904"), "the environment wins");
        assert_eq!(explicit_listen_addr_in(None, &dir.join("missing")), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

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
