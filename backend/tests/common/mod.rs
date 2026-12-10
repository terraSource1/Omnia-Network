// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! A throwaway project folder and database for driving the app without sockets.
//! The schema holds only the columns the Rust routes touch.
// Each test binary uses a different subset of these helpers
#![allow(dead_code)]

use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::Request;
use axum::Router;
use omnia_backend_rust::app;
use omnia_backend_rust::config::Settings;
use std::net::SocketAddr;

pub const LAN_CLIENT: &str = "10.99.0.7:51000";

const SCHEMA: &[&str] = &[
    "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'Worker', scope TEXT, assigned_location TEXT, allowed_areas TEXT, assigned_department TEXT, tenant_id TEXT)",
    "CREATE TABLE user_sessions (token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, role TEXT NOT NULL, ip TEXT DEFAULT '', created_at REAL NOT NULL, last_active REAL NOT NULL)",
    "CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE Asset_Hardware (ID INTEGER PRIMARY KEY, Nome TEXT, Reparto TEXT, Tipo_Dispositivo TEXT, IP_Address TEXT, MAC_Address TEXT)",
    "CREATE TABLE Network_Exceptions (ID INTEGER PRIMARY KEY, MAC_Address TEXT, IP_Address TEXT, Hostname TEXT, Motivo TEXT)",
    "CREATE TABLE Network_Threats (id INTEGER PRIMARY KEY AUTOINCREMENT, threat_type TEXT NOT NULL, source_ip TEXT, source_mac TEXT, hostname TEXT, vendor TEXT, switch_port TEXT, severity TEXT DEFAULT 'HIGH', details TEXT, status TEXT DEFAULT 'active', defense_action TEXT DEFAULT 'none', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)",
    // Admins need 2FA by default outside test runs, and these binaries do not all set OMNIA_TESTING:
    // the fixture switches the requirement off explicitly; tests/two_factor.rs switches it back on.
    "INSERT INTO system_settings (key, value) VALUES ('admin_2fa_required', 'false')",
    // the lawful-use confirmation of scans (session 20a) is given; tests/scan_terms.rs removes it
    "INSERT INTO system_settings (key, value) VALUES ('scan_terms_accepted', '{\"accepted\": true, \"by\": \"test\", \"how\": \"dialog\"}')",
];

pub struct TestApp {
    pub router: Router,
    pub pool: sqlx::SqlitePool,
    pub ctx: omnia_backend_rust::context::AppContext,
    pub root: std::path::PathBuf,
}

impl Drop for TestApp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl TestApp {
    pub async fn new(name: &str) -> Self {
        Self::with_web_dir(name, None).await
    }

    /// [`TestApp::new`] serving the static files of `web_dir` (default: a `frontend/` folder in the
    /// throwaway project, which does not exist).
    pub async fn with_web_dir(name: &str, web_dir: Option<std::path::PathBuf>) -> Self {
        Self::with_settings(name, web_dir, |_| {}).await
    }

    /// [`TestApp::with_web_dir`] with the settings changed by `edit` before the app is built.
    pub async fn with_settings(name: &str, web_dir: Option<std::path::PathBuf>, edit: impl FnOnce(&mut Settings)) -> Self {
        let root = std::env::temp_dir().join(format!("omnia-rust-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("data")).unwrap();
        let mut settings = Settings {
            project_root: root.clone(),
            db_path: root.join("data/test.db"),
            agent_token: String::new(),
            cors_origins: vec!["http://localhost:8000".into()],
            web_dir: web_dir.unwrap_or_else(|| root.join("frontend")),
            lite: false,
            wol_broadcast: "127.0.0.1:9".into(),
        };
        edit(&mut settings);
        let ctx = app::context(settings).await.unwrap();
        for statement in SCHEMA {
            sqlx::query(statement).execute(&ctx.pool).await.unwrap();
        }
        let pool = ctx.pool.clone();
        Self { router: app::router(ctx.clone()), pool, ctx, root }
    }

    /// The app as seen from a browser at `peer` ("ip:port"). Requests without a Host get the
    /// peer's address as Host, as every HTTP/1.1 client sends one. A write that carries the
    /// session cookie and names no page gets `Origin: http://<Host>`, as a browser sends on every
    /// write (the cookie write without one is refused, threat model 2026-12-10, T-015).
    pub fn from(&self, peer: &str) -> Router {
        self.peer_router(peer, true)
    }

    /// [`TestApp::from`] for a client that is not a browser: no `Origin` is added.
    pub fn script_from(&self, peer: &str) -> Router {
        self.peer_router(peer, false)
    }

    fn peer_router(&self, peer: &str, browser: bool) -> Router {
        let peer = peer.parse::<SocketAddr>().unwrap();
        self.router
            .clone()
            .layer(axum::middleware::map_request(move |mut request: Request<Body>| async move {
                use axum::http::{header, Method};
                if !request.headers().contains_key(header::HOST) {
                    request.headers_mut().insert(header::HOST, peer.to_string().parse().unwrap());
                }
                let write = matches!(*request.method(), Method::POST | Method::PUT | Method::PATCH | Method::DELETE);
                let names_page = request.headers().contains_key(header::ORIGIN) || request.headers().contains_key(header::REFERER);
                if browser && write && !names_page && omnia_backend_rust::access_control::carries_session_cookie(request.headers()) {
                    let host = request.headers()[header::HOST].to_str().unwrap_or_default().to_string();
                    if let Ok(origin) = format!("http://{host}").parse() {
                        request.headers_mut().insert(header::ORIGIN, origin);
                    }
                }
                request
            }))
            .layer(MockConnectInfo(peer))
    }
}

/// A session of `username` with a user row behind it: a session whose user row is missing
/// reaches no site data (`scope.rs`, fail closed), so tests acting as a real user need the row.
pub async fn session_with_user(pool: &sqlx::SqlitePool, username: &str, role: &str) -> String {
    sqlx::query("INSERT OR IGNORE INTO users (username, password, role) VALUES (?, 'x', ?)")
        .bind(username)
        .bind(role)
        .execute(pool)
        .await
        .unwrap();
    omnia_backend_rust::sessions::create(pool, username, role, "10.99.0.7").await.unwrap()
}

/// A per-server token of the Python server agent, bound to `server_id` (`server_agent_tokens.rs`):
/// what a server agent sends as `X-Server-Token` now that the loopback is not trusted on its own.
/// The same `server_id` always gets the same token.
pub async fn server_token(pool: &sqlx::SqlitePool, server_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let token = format!("{}test-{server_id}", omnia_backend_rust::server_agent_tokens::TOKEN_PREFIX);
    omnia_backend_rust::server_agent_tokens::ensure_table(pool).await.unwrap();
    sqlx::query("INSERT OR IGNORE INTO server_agent_tokens (token_hash, label, server_id, created_at) VALUES (?, 'test', ?, 0)")
        .bind(hex::encode(Sha256::digest(token.as_bytes())))
        .bind(server_id)
        .execute(pool)
        .await
        .unwrap();
    token
}

pub fn post_json(uri: &str, user_agent: &str, json: &str) -> Request<Body> {
    Request::post(uri)
        .header("content-type", "application/json")
        .header("user-agent", user_agent)
        .body(Body::from(json.to_string()))
        .unwrap()
}

/// Points `OMNIA_IPTABLES` at a fake iptables for the whole test binary (never the real firewall):
/// `allowed` = every call succeeds (a host with CAP_NET_ADMIN), else every call fails as an
/// unprivileged process does. A binary must always ask for the same kind.
pub fn fake_iptables(allowed: bool) {
    static SET: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let kind = *SET.get_or_init(|| {
        let script = std::env::temp_dir().join(format!("omnia-fake-iptables-{}-{allowed}", std::process::id()));
        let body = if allowed { "#!/bin/sh\nexit 0\n" } else { "#!/bin/sh\necho 'Permission denied (you must be root)' >&2\nexit 4\n" };
        std::fs::write(&script, body).unwrap();
        // the fake is a shell script: executable on Unix (its tests are Linux-only at run time)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::env::set_var(omnia_backend_rust::host_firewall::IPTABLES_ENV, &script);
        std::env::set_var("OMNIA_TESTING", "1");
        allowed
    });
    assert_eq!(kind, allowed, "one fake iptables kind per test binary");
}

pub async fn json_body(response: axum::response::Response) -> serde_json::Value {
    serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap()).unwrap()
}
