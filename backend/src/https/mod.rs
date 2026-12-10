// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! HTTPS in the binary (session 4n B): TLS and plain HTTP on the same listening port.
//!
//! The accept loop (`http_limits::serve_with_tls`) reads the first byte of each connection: `0x16`
//! (a TLS handshake record) goes through rustls, anything else is plain HTTP as before.
//!
//! - **When it is on**: by default whenever the listening address is not loopback-only. Off when
//!   Omnia listens on loopback (behind a reverse proxy such as Caddy, which terminates HTTPS
//!   itself) or with `OMNIA_HTTPS=off` (a proxy on a non-loopback address); `OMNIA_HTTPS=on`
//!   forces it, also on loopback.
//! - **Certificates**: [`certs`] (`data/tls/`, a local CA and a server certificate it signs, or the
//!   person's own `server.crt`/`server.key`).
//! - **Plain HTTP from another machine** while it is on: [`guard`] (pages redirected to https://,
//!   password routes refused with `https_required`, the rest of `/api` still served for old
//!   agents). Loopback clients are never touched.
//! - **Which requests came over TLS**: the accept loop marks them with the [`DirectTls`] request
//!   extension and runs them inside [`scope_direct_tls`], so code that only sees the headers (the
//!   session cookie) can ask [`request_is_direct_tls`]. Never derived from a client header.
//! - No HSTS: with a self-signed CA it would make the browser's certificate warning impossible to
//!   get past.

pub mod certs;
pub mod guard;
pub mod routes;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};

/// `on` forces the built-in HTTPS, `off` switches it off; anything else (or unset) decides by the
/// listening address.
pub const ENV: &str = "OMNIA_HTTPS";
/// The first byte of a TLS connection (ContentType handshake).
pub const TLS_HANDSHAKE_BYTE: u8 = 0x16;

/// Marks a request that arrived on a TLS connection Omnia terminated itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectTls;

tokio::task_local! {
    static DIRECT_TLS: bool;
}

/// Runs `future` (the handling of one request) knowing whether its connection is TLS.
pub async fn scope_direct_tls<F: std::future::Future>(tls: bool, future: F) -> F::Output {
    DIRECT_TLS.scope(tls, future).await
}

/// The request being handled arrived over Omnia's own TLS (false outside a request).
pub fn request_is_direct_tls() -> bool {
    DIRECT_TLS.try_with(|tls| *tls).unwrap_or(false)
}

/// Why the built-in HTTPS is on or off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// On: the listening address is reachable from other machines.
    OnByAddress,
    /// On: `OMNIA_HTTPS=on`.
    OnForced,
    /// Off: loopback only, a reverse proxy in front terminates HTTPS.
    OffLoopback,
    /// Off: `OMNIA_HTTPS=off`.
    OffForced,
}

impl Decision {
    pub fn is_on(self) -> bool {
        matches!(self, Decision::OnByAddress | Decision::OnForced)
    }
}

/// On or off for this listening address and `OMNIA_HTTPS` value.
pub fn decide(listen: SocketAddr, setting: Option<&str>) -> Decision {
    use crate::util_parse::{parse_switch, SwitchValue};
    match parse_switch(setting) {
        SwitchValue::On | SwitchValue::Legacy => Decision::OnForced,
        SwitchValue::Off => Decision::OffForced,
        SwitchValue::Invalid => {
            tracing::warn!("{ENV}={} is not a switch value: decided by the listening address", setting.unwrap_or_default().trim());
            by_address(listen)
        }
        SwitchValue::Unset => by_address(listen),
    }
}

fn by_address(listen: SocketAddr) -> Decision {
    if listen.ip().to_canonical().is_loopback() {
        Decision::OffLoopback
    } else {
        Decision::OnByAddress
    }
}

/// What the HTTPS card and the agent scripts need to know, set once at start.
#[derive(Debug, Clone)]
pub struct Status {
    pub decision: Decision,
    pub port: u16,
    /// The certificate in use (None while off or after an error).
    pub info: Option<certs::Info>,
    /// Why HTTPS could not start although it should have (the server then speaks plain HTTP).
    pub error: Option<String>,
}

impl Status {
    /// TLS connections are accepted.
    pub fn active(&self) -> bool {
        self.info.is_some()
    }
}

static STATUS: RwLock<Option<Arc<Status>>> = RwLock::new(None);

/// The state set by [`start`]; None before it ran (tests that build only the router).
pub fn status() -> Option<Arc<Status>> {
    STATUS.read().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn set_status(status: Option<Status>) {
    *STATUS.write().unwrap_or_else(|e| e.into_inner()) = status.map(Arc::new);
}

/// The local CA of the certificate in use (PEM, SHA-256 of the file) while the built-in HTTPS
/// is active with Omnia's own certificates.
pub fn local_ca() -> Option<(String, String)> {
    let info = status()?.info.clone()?;
    Some((info.ca_pem?, info.ca_sha256?))
}

/// `name` from the environment, else from the project's `.env`.
fn setting(project_root: &Path, name: &str) -> Option<String> {
    std::env::var(name).ok().or_else(|| {
        dotenvy::from_path_iter(project_root.join(".env")).ok()?.filter_map(Result::ok).find(|(k, _)| k == name).map(|(_, v)| v)
    })
}

/// The rustls configuration for `loaded`: HTTP/1.1 only (as the plain side), ring, TLS 1.2 and 1.3.
pub fn server_config(loaded: certs::Loaded) -> Result<Arc<rustls::ServerConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(loaded.chain, loaded.key)
        .map_err(|e| format!("certificate and key do not fit together: {e}"))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Decides, prepares the certificates and records the state. Returns the TLS acceptor when HTTPS
/// is on; on an error the server keeps speaking plain HTTP (logged and shown on the HTTPS card).
pub async fn start(project_root: &Path, listen: SocketAddr) -> Option<tokio_rustls::TlsAcceptor> {
    let decision = decide(listen, setting(project_root, ENV).as_deref());
    let mut status = Status { decision, port: listen.port(), info: None, error: None };
    if !decision.is_on() {
        tracing::info!("HTTPS in Omnia off ({decision:?}): plain HTTP on {listen}");
        set_status(Some(status));
        return None;
    }
    let dir = certs::tls_dir(project_root);
    let extra = setting(project_root, certs::NAMES_ENV).unwrap_or_default();
    let prepared = tokio::task::spawn_blocking(move || {
        let loaded = certs::load_or_create(&dir, &certs::Wanted::this_machine_and(&extra))?;
        let info = loaded.info.clone();
        server_config(loaded).map(|config| (config, info))
    })
    .await
    .unwrap_or_else(|e| Err(format!("certificate task failed: {e}")));
    let acceptor = match prepared {
        Ok((config, info)) => {
            tracing::info!("HTTPS in Omnia on: https://{listen} (plain HTTP from other machines is redirected)");
            status.info = Some(info);
            Some(tokio_rustls::TlsAcceptor::from(config))
        }
        Err(e) => {
            tracing::error!("HTTPS in Omnia could not start, plain HTTP only: {e}");
            status.error = Some(e);
            None
        }
    };
    set_status(Some(status));
    acceptor
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn on_unless_loopback_or_switched_off() {
        let lan: SocketAddr = "0.0.0.0:8000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:8000".parse().unwrap();
        let local6: SocketAddr = "[::1]:8000".parse().unwrap();
        assert_eq!(decide(lan, None), Decision::OnByAddress);
        assert_eq!(decide("192.0.2.4:8000".parse().unwrap(), Some("")), Decision::OnByAddress);
        assert_eq!(decide(local, None), Decision::OffLoopback, "the home install behind Caddy");
        assert_eq!(decide(local6, Some("maybe")), Decision::OffLoopback);
        assert_eq!(decide(lan, Some(" OFF ")), Decision::OffForced);
        assert_eq!(decide(local, Some("on")), Decision::OnForced);
        assert!(decide(local, Some("on")).is_on() && !decide(lan, Some("off")).is_on());
    }

    #[tokio::test]
    async fn the_tls_mark_exists_only_inside_the_request_scope() {
        assert!(!request_is_direct_tls());
        assert!(scope_direct_tls(true, async { request_is_direct_tls() }).await);
        assert!(!scope_direct_tls(false, async { request_is_direct_tls() }).await);
    }
}
