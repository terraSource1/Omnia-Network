// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! "Server on the internet" (session 20a-net, part A): the WireGuard tunnel between Omnia and a
//! rented Linux server. Omnia is never exposed to the internet: the rented server listens on one
//! UDP port, the Omnia PC dials out to it, and each side lets only the other's tunnel address in.
//! Omnia changes no network or firewall by itself: it generates the two configs and the commands
//! the user pastes on each machine.
//!
//! The two key pairs are created here (X25519 of `packs::envelope`, the curve crate already in
//! the tree). The private keys are in the answer of the POST only: never stored, never logged.
//! The table keeps public data only (public keys, tunnel addresses, the server's address).
//! Routes under `/api/endpoint/server-tunnel` (Admin, reads included: `access_control`).

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::py_compat::internal_server_error;
use crate::util_time::now_iso;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use rand::RngCore;
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const DEFAULT_SUBNET: &str = "10.66.0.0/24";
pub const DEFAULT_PORT: u16 = 51820;
const MAX_TUNNELS: i64 = 20;
const MAX_NAME_CHARS: usize = 64;
/// The interface on the rented server (`/etc/wireguard/wg0.conf`, `wg-quick@wg0`).
pub const SERVER_INTERFACE: &str = "wg0";
/// The interface on the Omnia PC: one per tunnel, so another VPN's `wg0` is never touched.
pub fn omnia_interface(id: i64) -> String {
    format!("wg-omnia-{id}")
}

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// A WireGuard key pair in the `wg genkey` / `wg pubkey` text form.
pub struct KeyPair {
    pub private: String,
    pub public: String,
}

/// The key pair of `secret`, clamped as `wg genkey` does.
pub fn key_pair_from(mut secret: [u8; 32]) -> KeyPair {
    secret[0] &= 248;
    secret[31] &= 127;
    secret[31] |= 64;
    let public = crate::packs::envelope::public_of(&secret);
    let pair = KeyPair { private: B64.encode(secret), public: B64.encode(public) };
    secret.fill(0);
    pair
}

pub fn new_key_pair() -> KeyPair {
    let mut secret = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    key_pair_from(secret)
}

/// The private tunnel network: IPv4, a private range, /16 to /29, host bits zero.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Subnet {
    pub network: Ipv4Addr,
    pub prefix: u8,
}

impl Subnet {
    fn host(&self, n: u32) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network) + n)
    }
    /// Omnia's address in the tunnel (the first host).
    pub fn omnia_ip(&self) -> Ipv4Addr {
        self.host(1)
    }
    /// The rented server's address in the tunnel (the second host).
    pub fn server_ip(&self) -> Ipv4Addr {
        self.host(2)
    }
    fn mask(&self) -> u32 {
        u32::MAX << (32 - u32::from(self.prefix))
    }
    pub fn overlaps(&self, other: &Subnet) -> bool {
        let mask = self.mask() & other.mask();
        u32::from(self.network) & mask == u32::from(other.network) & mask
    }
}

impl std::fmt::Display for Subnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // RFC 1918 and the shared address space of RFC 6598 (100.64.0.0/10)
    ip.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64)
}

pub fn parse_subnet(text: &str) -> Result<Subnet, &'static str> {
    let (ip, prefix) = text.trim().split_once('/').ok_or("invalid_subnet")?;
    let network: Ipv4Addr = ip.parse().map_err(|_| "invalid_subnet")?;
    if prefix.is_empty() || prefix.len() > 2 || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid_subnet");
    }
    let prefix: u8 = prefix.parse().map_err(|_| "invalid_subnet")?;
    if !(16..=29).contains(&prefix) {
        return Err("invalid_subnet");
    }
    let subnet = Subnet { network, prefix };
    if u32::from(network) & !subnet.mask() != 0 {
        return Err("invalid_subnet");
    }
    if !is_private_v4(network) {
        return Err("subnet_not_private");
    }
    Ok(subnet)
}

/// The rented server's public address as WireGuard's `Endpoint` wants it: a DNS name or IPv4
/// address, or an IPv6 address (put in brackets). Nothing else reaches a config or a command.
pub fn parse_endpoint(text: &str) -> Result<String, &'static str> {
    let text = text.trim();
    let bare = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')).unwrap_or(text);
    if let Ok(v6) = bare.parse::<Ipv6Addr>() {
        if v6.is_loopback() || v6.is_unspecified() {
            return Err("invalid_endpoint");
        }
        return Ok(format!("[{v6}]"));
    }
    if text.contains(':') || !crate::agent_install::valid_host(text) {
        return Err("invalid_endpoint");
    }
    if let Ok(v4) = text.parse::<Ipv4Addr>() {
        if v4.is_loopback() || v4.is_unspecified() || v4.is_broadcast() {
            return Err("invalid_endpoint");
        }
    }
    Ok(text.to_ascii_lowercase())
}

fn parse_name(value: Option<&Value>) -> Result<String, &'static str> {
    let name = value.and_then(Value::as_str).unwrap_or("").trim();
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS || name.chars().any(char::is_control) {
        return Err("invalid_name");
    }
    Ok(name.to_string())
}

fn parse_port(value: Option<&Value>) -> Result<u16, &'static str> {
    match value {
        None | Some(Value::Null) => Ok(DEFAULT_PORT),
        Some(v) => v.as_u64().filter(|p| (1..=65535).contains(p)).map(|p| p as u16).ok_or("invalid_port"),
    }
}

/// What the Admin asked for, checked.
pub struct Request {
    pub name: String,
    pub endpoint: String,
    pub port: u16,
    pub subnet: Subnet,
}

pub fn parse_request(map: &Map<String, Value>) -> Result<Request, &'static str> {
    let name = parse_name(map.get("name"))?;
    let endpoint = parse_endpoint(map.get("endpoint").and_then(Value::as_str).unwrap_or(""))?;
    let port = parse_port(map.get("port"))?;
    let subnet = match map.get("subnet").and_then(Value::as_str).map(str::trim) {
        None | Some("") => parse_subnet(DEFAULT_SUBNET)?,
        Some(text) => parse_subnet(text)?,
    };
    Ok(Request { name, endpoint, port, subnet })
}

/// One tunnel with both key pairs, as long as the POST answer is being built.
pub struct Plan<'a> {
    pub id: i64,
    pub request: &'a Request,
    pub omnia: &'a KeyPair,
    pub server: &'a KeyPair,
}

/// `/etc/wireguard/wg0.conf` of the rented server: it listens, and lets in Omnia's address only.
pub fn server_config(p: &Plan) -> String {
    let s = &p.request.subnet;
    format!(
        "[Interface]\nAddress = {}/{}\nListenPort = {}\nPrivateKey = {}\n\n[Peer]\n# Omnia\nPublicKey = {}\nAllowedIPs = {}/32\n",
        s.server_ip(),
        s.prefix,
        p.request.port,
        p.server.private,
        p.omnia.public,
        s.omnia_ip()
    )
}

/// `/etc/wireguard/wg-omnia-<id>.conf` of the Omnia PC: it dials out (nothing to open here) and
/// routes the server's tunnel address only.
pub fn omnia_config(p: &Plan) -> String {
    let s = &p.request.subnet;
    format!(
        "[Interface]\nAddress = {}/{}\nPrivateKey = {}\n\n[Peer]\n# {}\nPublicKey = {}\nEndpoint = {}:{}\nAllowedIPs = {}/32\nPersistentKeepalive = 25\n",
        s.omnia_ip(),
        s.prefix,
        p.omnia.private,
        p.request.endpoint,
        p.server.public,
        p.request.endpoint,
        p.request.port,
        s.server_ip()
    )
}

/// Install WireGuard, write the config with mode 600 (quoted here-document: nothing expands),
/// start it at boot. `firewall`: the lines that open the listening port, if any.
fn commands(interface: &str, config: &str, firewall: &str) -> String {
    let path = format!("/etc/wireguard/{interface}.conf");
    format!(
        "# Debian / Ubuntu (Fedora / RHEL: sudo dnf install -y wireguard-tools)\n\
         sudo apt-get update && sudo apt-get install -y wireguard\n\
         sudo install -d -m 700 /etc/wireguard\n\
         sudo install -m 600 /dev/null {path}\n\
         sudo tee {path} > /dev/null <<'OMNIA_WG_EOF'\n\
         {config}OMNIA_WG_EOF\n\
         sudo systemctl enable --now wg-quick@{interface}\n\
         {firewall}\
         sudo wg show {interface}\n"
    )
}

pub fn server_commands(p: &Plan) -> String {
    let port = p.request.port;
    let firewall = format!(
        "# open only UDP {port} (firewalld: sudo firewall-cmd --permanent --add-port={port}/udp && sudo firewall-cmd --reload)\n\
         sudo ufw allow {port}/udp\n"
    );
    commands(SERVER_INTERFACE, &server_config(p), &firewall)
}

pub fn omnia_commands(p: &Plan) -> String {
    commands(&omnia_interface(p.id), &omnia_config(p), "")
}

// ---- storage: public data only

pub async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS server_tunnels (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, \
         endpoint TEXT NOT NULL, port INTEGER NOT NULL, subnet TEXT NOT NULL, omnia_ip TEXT NOT NULL, server_ip TEXT NOT NULL, \
         omnia_public_key TEXT NOT NULL, server_public_key TEXT NOT NULL, created_at TEXT NOT NULL, created_by TEXT NOT NULL)",
    )
    .execute(pool)
    .await?;
    Ok(())
}

type Row = (i64, String, String, i64, String, String, String, String, String, String, String);
const COLUMNS: &str = "id, name, endpoint, port, subnet, omnia_ip, server_ip, omnia_public_key, server_public_key, created_at, created_by";

fn row_json(r: Row) -> Value {
    json!({
        "id": r.0, "name": r.1, "endpoint": r.2, "port": r.3, "subnet": r.4, "omnia_ip": r.5, "server_ip": r.6,
        "omnia_public_key": r.7, "server_public_key": r.8, "created_at": r.9, "created_by": r.10,
        "omnia_interface": omnia_interface(r.0), "server_interface": SERVER_INTERFACE,
    })
}

fn refuse(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code, "code": code, "error": code }))).into_response()
}

fn storage_error(what: &str, e: sqlx::Error) -> Response {
    tracing::error!("server tunnel: {what}: {e}");
    internal_server_error()
}

/// `GET /api/endpoint/server-tunnel`: the tunnels (public data) and the defaults of the form.
pub async fn list(State(ctx): State<AppContext>) -> Response {
    let result = async {
        ensure_schema(&ctx.pool).await?;
        sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM server_tunnels ORDER BY id")).fetch_all(&ctx.pool).await
    }
    .await;
    match result {
        Ok(rows) => Json(json!({
            "status": "success",
            "defaults": { "subnet": DEFAULT_SUBNET, "port": DEFAULT_PORT },
            "tunnels": rows.into_iter().map(row_json).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(e) => storage_error("tunnels not readable", e),
    }
}

enum Created {
    Done(Row),
    TooMany,
    SubnetInUse,
}

async fn insert(pool: &SqlitePool, r: &Request, omnia: &KeyPair, server: &KeyPair, user: &str) -> Result<Created, sqlx::Error> {
    ensure_schema(pool).await?;
    let mut tx = pool.begin().await?;
    let subnets: Vec<String> = sqlx::query_scalar("SELECT subnet FROM server_tunnels").fetch_all(&mut *tx).await?;
    if subnets.len() as i64 >= MAX_TUNNELS {
        return Ok(Created::TooMany);
    }
    if subnets.iter().filter_map(|s| parse_subnet(s).ok()).any(|s| s.overlaps(&r.subnet)) {
        return Ok(Created::SubnetInUse);
    }
    let id = sqlx::query(
        "INSERT INTO server_tunnels (name, endpoint, port, subnet, omnia_ip, server_ip, omnia_public_key, server_public_key, created_at, created_by) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&r.name)
    .bind(&r.endpoint)
    .bind(i64::from(r.port))
    .bind(r.subnet.to_string())
    .bind(r.subnet.omnia_ip().to_string())
    .bind(r.subnet.server_ip().to_string())
    .bind(&omnia.public)
    .bind(&server.public)
    .bind(now_iso())
    .bind(user)
    .execute(&mut *tx)
    .await?
    .last_insert_rowid();
    let row = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM server_tunnels WHERE id = ?")).bind(id).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok(Created::Done(row))
}

/// `POST /api/endpoint/server-tunnel` `{name, endpoint, port?, subnet?}`: creates both key pairs,
/// stores the public data and answers once with the two configs and the commands (the only place
/// the private keys ever appear; `Cache-Control: no-store`).
pub async fn create(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&body) else { return detail(StatusCode::BAD_REQUEST, "body must be a JSON object") };
    let request = match parse_request(&map) {
        Ok(r) => r,
        Err(code) => return refuse(StatusCode::BAD_REQUEST, code),
    };
    let (omnia, server) = (new_key_pair(), new_key_pair());
    let user = crate::audit_chain::current_actor();
    let row = match insert(&ctx.pool, &request, &omnia, &server, &user).await {
        Ok(Created::Done(row)) => row,
        Ok(Created::TooMany) => return refuse(StatusCode::CONFLICT, "too_many_tunnels"),
        Ok(Created::SubnetInUse) => return refuse(StatusCode::CONFLICT, "subnet_in_use"),
        Err(e) => return storage_error("tunnel not added", e),
    };
    let plan = Plan { id: row.0, request: &request, omnia: &omnia, server: &server };
    let details = format!(
        "WireGuard tunnel '{}' ({}) to {}:{} prepared, subnet {}; private keys shown once, not stored",
        request.name,
        omnia_interface(row.0),
        request.endpoint,
        request.port,
        request.subnet
    );
    crate::audit_chain::record_here(&ctx.pool, "server_tunnel_created", &details).await;
    tracing::info!("server tunnel {} prepared by {user}", row.0);
    let answer = json!({
        "status": "success",
        "tunnel": row_json(row),
        "server_config": server_config(&plan),
        "server_commands": server_commands(&plan),
        "omnia_config": omnia_config(&plan),
        "omnia_commands": omnia_commands(&plan),
    });
    ([(header::CACHE_CONTROL, "no-store")], Json(answer)).into_response()
}

/// `DELETE /api/endpoint/server-tunnel/:id`: forgets the tunnel (the machines keep their config
/// until the user removes it).
pub async fn delete(State(ctx): State<AppContext>, Path(id): Path<String>) -> Response {
    let id = match crate::util_parse::int_path("tunnel_id", id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let result = async {
        ensure_schema(&ctx.pool).await?;
        sqlx::query_as::<_, (String, String)>("DELETE FROM server_tunnels WHERE id = ? RETURNING name, endpoint").bind(id).fetch_optional(&ctx.pool).await
    }
    .await;
    match result {
        Ok(Some((name, endpoint))) => {
            let details = format!("WireGuard tunnel '{name}' ({}) to {endpoint} removed from Omnia", omnia_interface(id));
            crate::audit_chain::record_here(&ctx.pool, "server_tunnel_deleted", &details).await;
            Json(json!({ "status": "success" })).into_response()
        }
        Ok(None) => refuse(StatusCode::NOT_FOUND, "tunnel_not_found"),
        Err(e) => storage_error("tunnel not removed", e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> [u8; 32] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    #[test]
    fn key_pairs_match_rfc_7748_and_wg() {
        // RFC 7748 section 6.1, Alice: the public key of her (unclamped) private key
        let alice = key_pair_from(unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
        assert_eq!(B64.decode(&alice.public).unwrap(), unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
        // the stored private key is clamped, as `wg genkey` writes it
        let private = B64.decode(&alice.private).unwrap();
        assert_eq!((private[0] & 7, private[31] & 0xc0), (0, 64));
        let (a, b) = (new_key_pair(), new_key_pair());
        assert_ne!(a.private, b.private);
        assert_eq!((a.private.len(), a.public.len()), (44, 44));
    }

    #[test]
    fn subnets_are_private_ipv4_networks() {
        let s = parse_subnet(DEFAULT_SUBNET).unwrap();
        assert_eq!((s.omnia_ip().to_string(), s.server_ip().to_string(), s.to_string()), ("10.66.0.1".into(), "10.66.0.2".into(), "10.66.0.0/24".into()));
        for ok in ["192.168.77.0/24", "172.20.0.0/16", "100.64.10.0/29"] {
            assert!(parse_subnet(ok).is_ok(), "{ok}");
        }
        for bad in ["10.66.0.1/24", "10.66.0.0", "10.66.0.0/8", "10.66.0.0/30", "10.66.0.0/+24", "x/24", "10.66.0.0/024", "fd00::/64"] {
            assert_eq!(parse_subnet(bad), Err("invalid_subnet"), "{bad}");
        }
        assert_eq!(parse_subnet("8.8.8.0/24"), Err("subnet_not_private"));
        let wide = parse_subnet("10.66.0.0/16").unwrap();
        assert!(wide.overlaps(&s) && s.overlaps(&wide));
        assert!(!s.overlaps(&parse_subnet("10.66.1.0/24").unwrap()));
    }

    #[test]
    fn endpoints_cannot_break_a_config_or_a_command() {
        assert_eq!(parse_endpoint(" Web.Example.org ").unwrap(), "web.example.org");
        assert_eq!(parse_endpoint("203.0.113.5").unwrap(), "203.0.113.5");
        assert_eq!(parse_endpoint("2001:db8::5").unwrap(), "[2001:db8::5]");
        assert_eq!(parse_endpoint("[2001:db8::5]").unwrap(), "[2001:db8::5]");
        for bad in ["", "host:51820", "a b", "x'; rm -rf /", "x\nPostUp = id", "127.0.0.1", "0.0.0.0", "::1", "-bad.example"] {
            assert_eq!(parse_endpoint(bad), Err("invalid_endpoint"), "{bad:?}");
        }
    }

    #[test]
    fn configs_and_commands_hold_what_each_side_needs() {
        let mut map = Map::new();
        map.insert("name".into(), json!("Website"));
        map.insert("endpoint".into(), json!("web.example.org"));
        let request = parse_request(&map).unwrap();
        assert_eq!((request.port, request.subnet.to_string()), (DEFAULT_PORT, DEFAULT_SUBNET.to_string()));
        let omnia = key_pair_from([1; 32]);
        let server = key_pair_from([2; 32]);
        let plan = Plan { id: 3, request: &request, omnia: &omnia, server: &server };
        let sc = server_config(&plan);
        assert!(sc.contains("Address = 10.66.0.2/24\nListenPort = 51820\n") && sc.contains(&format!("PrivateKey = {}\n", server.private)));
        assert!(sc.contains(&format!("PublicKey = {}\nAllowedIPs = 10.66.0.1/32\n", omnia.public)) && !sc.contains(&omnia.private));
        let oc = omnia_config(&plan);
        assert!(oc.contains("Address = 10.66.0.1/24\n") && oc.contains(&format!("PrivateKey = {}\n", omnia.private)) && !oc.contains("ListenPort"));
        assert!(oc.contains("Endpoint = web.example.org:51820\nAllowedIPs = 10.66.0.2/32\n") && !oc.contains(&server.private));
        let cmd = server_commands(&plan);
        assert!(cmd.contains("sudo install -m 600 /dev/null /etc/wireguard/wg0.conf\nsudo tee /etc/wireguard/wg0.conf > /dev/null <<'OMNIA_WG_EOF'\n"));
        assert!(cmd.contains(&format!("{sc}OMNIA_WG_EOF\nsudo systemctl enable --now wg-quick@wg0\n")));
        assert!(cmd.contains("sudo ufw allow 51820/udp\n") && !cmd.contains("ufw allow 22") && !cmd.contains("8000"));
        let oc_cmd = omnia_commands(&plan);
        assert!(oc_cmd.contains("/etc/wireguard/wg-omnia-3.conf") && oc_cmd.contains("wg-quick@wg-omnia-3") && !oc_cmd.contains("ufw"));
        map.insert("port".into(), json!(70000));
        assert_eq!(parse_request(&map).err(), Some("invalid_port"));
        map.insert("port".into(), json!(443));
        map.insert("name".into(), json!("a\nb"));
        assert_eq!(parse_request(&map).err(), Some("invalid_name"));
    }
}
