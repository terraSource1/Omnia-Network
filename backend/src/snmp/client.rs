// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The SNMP manager side: v2c (community) and v3 (USM authPriv) sessions over UDP with GET,
//! GETNEXT, GETBULK and WALK. Read only: `pdu::Request` has no SET, so neither has this file.
//!
//! Each request has a timeout and a retry; requests of one session are spaced by `MIN_GAP`
//! (the per-device rate limit), a walk stops at `max_rows`, at the end of the subtree, at
//! endOfMibView, or when the agent returns an OID that does not grow (a broken agent cannot
//! keep us looping). Answers that do not match the request id are ignored, up to
//! `MAX_STRAY_PACKETS` per request.

use super::ber::{Oid, Value};
use super::pdu::{self, Pdu, Received, Request};
use super::usm::{self, AuthProto, Engine, UsmUser};
use rand::RngCore;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_RETRIES: u32 = 1;
/// The smallest pause between two requests to the same device.
pub const MIN_GAP: Duration = Duration::from_millis(15);
const MAX_STRAY_PACKETS: usize = 16;
const RECV_BUFFER: usize = 65_535;
pub const BULK_REPETITIONS: u32 = 20;

#[derive(Clone)]
pub enum Credentials {
    V2c { community: String },
    V3 { user: String, auth: AuthProto, auth_password: String, priv_password: String },
}

impl std::fmt::Debug for Credentials {
    // never prints a secret
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Credentials::V2c { .. } => f.write_str("V2c { .. }"),
            Credentials::V3 { auth, .. } => write!(f, "V3 {{ auth: {}, .. }}", auth.name()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Target {
    pub addr: SocketAddr,
    pub credentials: Credentials,
    pub timeout: Duration,
    pub retries: u32,
}

impl Target {
    pub fn new(addr: SocketAddr, credentials: Credentials) -> Self {
        Self { addr, credentials, timeout: DEFAULT_TIMEOUT, retries: DEFAULT_RETRIES }
    }
}

/// Fixed error codes (the UI translates them, `snmp.status.*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmpError {
    Timeout,
    Auth,
    Decode,
    Agent(i64),
    Io,
}

impl SnmpError {
    pub fn code(&self) -> &'static str {
        match self {
            SnmpError::Timeout => "timeout",
            SnmpError::Auth => "auth_error",
            SnmpError::Decode => "decode_error",
            SnmpError::Agent(_) => "agent_error",
            SnmpError::Io => "network_error",
        }
    }
}

pub type SnmpResult<T> = Result<T, SnmpError>;

struct V3State {
    engine: Engine,
    engine_at: Instant,
    user: UsmUser,
}

pub struct Session {
    target: Target,
    socket: UdpSocket,
    v3: Option<V3State>,
    next_id: i32,
    last_request: Option<Instant>,
    /// Requests sent by this session (tests and the poller's budget).
    pub requests_sent: u32,
}

impl Session {
    pub async fn open(target: Target) -> SnmpResult<Session> {
        let bind: SocketAddr = if target.addr.is_ipv4() { "0.0.0.0:0".parse().expect("literal") } else { "[::]:0".parse().expect("literal") };
        let socket = UdpSocket::bind(bind).await.map_err(|_| SnmpError::Io)?;
        // a connected socket only receives datagrams from the agent's address and port
        socket.connect(target.addr).await.map_err(|_| SnmpError::Io)?;
        let first_id = (rand::thread_rng().next_u32() & 0x3FFF_FFFF) as i32;
        Ok(Session { target, socket, v3: None, next_id: first_id.max(1), last_request: None, requests_sent: 0 })
    }

    fn take_id(&mut self) -> i32 {
        self.next_id = if self.next_id >= i32::MAX - 1 { 1 } else { self.next_id + 1 };
        self.next_id
    }

    async fn pace(&mut self) {
        if let Some(last) = self.last_request {
            let since = last.elapsed();
            if since < MIN_GAP {
                tokio::time::sleep(MIN_GAP - since).await;
            }
        }
        self.last_request = Some(Instant::now());
    }

    /// Sends `bytes` and waits for an answer `accept` takes, with the target's timeout and retries.
    async fn exchange<T>(&mut self, bytes: &[u8], accept: impl Fn(&[u8]) -> Option<SnmpResult<T>>) -> SnmpResult<T> {
        let mut buf = vec![0u8; RECV_BUFFER];
        for _ in 0..=self.target.retries {
            self.pace().await;
            self.requests_sent += 1;
            self.socket.send(bytes).await.map_err(|_| SnmpError::Io)?;
            let deadline = tokio::time::Instant::now() + self.target.timeout;
            let mut strays = 0;
            while strays < MAX_STRAY_PACKETS {
                let received = tokio::time::timeout_at(deadline, self.socket.recv(&mut buf)).await;
                let n = match received {
                    Err(_) => break,
                    // ICMP port unreachable shows up as an error on a connected socket: no agent there
                    Ok(Err(_)) => return Err(SnmpError::Timeout),
                    Ok(Ok(n)) => n,
                };
                if let Some(result) = accept(&buf[..n]) {
                    return result;
                }
                strays += 1;
            }
        }
        Err(SnmpError::Timeout)
    }

    async fn discover(&mut self) -> SnmpResult<()> {
        let Credentials::V3 { user, auth, auth_password, priv_password } = self.target.credentials.clone() else { return Ok(()) };
        let msg_id = self.take_id();
        let request_id = self.take_id();
        let probe = usm::encode_discovery(msg_id, request_id);
        let engine = self
            .exchange(&probe, |answer| {
                let msg = usm::decode_message(answer).ok()?;
                if msg.msg_id != i64::from(msg_id) {
                    return None;
                }
                if msg.security.engine_id.is_empty() {
                    return Some(Err(SnmpError::Decode));
                }
                Some(Ok(Engine { id: msg.security.engine_id.clone(), boots: msg.security.boots, time: msg.security.time }))
            })
            .await?;
        let engine_id = engine.id.clone();
        // two 1 MiB hashes: off the async threads
        let user = tokio::task::spawn_blocking(move || UsmUser::localize(&user, auth, &auth_password, &priv_password, &engine_id))
            .await
            .map_err(|_| SnmpError::Io)?;
        self.v3 = Some(V3State { engine, engine_at: Instant::now(), user });
        Ok(())
    }

    fn current_engine(state: &V3State) -> Engine {
        let elapsed = u32::try_from(state.engine_at.elapsed().as_secs()).unwrap_or(u32::MAX);
        Engine { id: state.engine.id.clone(), boots: state.engine.boots, time: state.engine.time.saturating_add(elapsed) }
    }

    async fn request(&mut self, request: Request, oids: &[Oid]) -> SnmpResult<Pdu> {
        match self.target.credentials.clone() {
            Credentials::V2c { community } => {
                let request_id = self.take_id();
                let bytes = pdu::encode_community_message(pdu::VERSION_2C, community.as_bytes(), request, request_id, oids);
                let pdu = self
                    .exchange(&bytes, |answer| {
                        let msg = pdu::decode_community_message(answer).ok()?;
                        match msg.pdu {
                            Received::Pdu(p) if p.tag == pdu::TAG_RESPONSE && p.request_id == i64::from(request_id) => Some(Ok(p)),
                            _ => None,
                        }
                    })
                    .await?;
                check_status(pdu)
            }
            Credentials::V3 { .. } => {
                if self.v3.is_none() {
                    self.discover().await?;
                }
                // one retry after a "not in time window" report, with the agent's new clock
                for _ in 0..2 {
                    let state = self.v3.as_ref().ok_or(SnmpError::Auth)?;
                    let engine = Self::current_engine(state);
                    let user = state.user.clone();
                    let (msg_id, request_id) = (self.take_id(), self.take_id());
                    let mut salt = [0u8; 8];
                    rand::thread_rng().fill_bytes(&mut salt);
                    let bytes = usm::encode_message(msg_id, &engine, Some(&user), request, request_id, oids, salt);
                    let answer = self
                        .exchange(&bytes, |answer| {
                            let msg = usm::decode_message(answer).ok()?;
                            if msg.msg_id != i64::from(msg_id) {
                                return None;
                            }
                            Some(Ok((answer.to_vec(), msg)))
                        })
                        .await?;
                    let (raw, msg) = answer;
                    let user_for_open = (msg.flags & usm::FLAG_AUTH != 0).then_some(&user);
                    let received = usm::open(&raw, &msg, user_for_open).map_err(|_| SnmpError::Auth)?;
                    let Received::Pdu(p) = received else { return Err(SnmpError::Decode) };
                    if p.tag == pdu::TAG_REPORT {
                        let not_in_time = p.varbinds.iter().any(|(oid, _)| oid.to_string() == usm::NOT_IN_TIME_WINDOWS);
                        if not_in_time && msg.security.engine_id == engine.id {
                            if let Some(state) = self.v3.as_mut() {
                                state.engine.boots = msg.security.boots;
                                state.engine.time = msg.security.time;
                                state.engine_at = Instant::now();
                            }
                            continue;
                        }
                        return Err(SnmpError::Auth);
                    }
                    // an answer that is not authenticated is not trusted
                    if msg.flags & usm::FLAG_AUTH == 0 || p.tag != pdu::TAG_RESPONSE || p.request_id != i64::from(request_id) {
                        return Err(SnmpError::Auth);
                    }
                    return check_status(p);
                }
                Err(SnmpError::Auth)
            }
        }
    }

    pub async fn get(&mut self, oids: &[Oid]) -> SnmpResult<Vec<(Oid, Value)>> {
        self.request(Request::Get, oids).await.map(|p| p.varbinds)
    }

    pub async fn get_next(&mut self, oids: &[Oid]) -> SnmpResult<Vec<(Oid, Value)>> {
        self.request(Request::GetNext, oids).await.map(|p| p.varbinds)
    }

    pub async fn get_bulk(&mut self, oids: &[Oid], max_repetitions: u32) -> SnmpResult<Vec<(Oid, Value)>> {
        self.request(Request::GetBulk { non_repeaters: 0, max_repetitions }, oids).await.map(|p| p.varbinds)
    }

    /// Every (OID, value) under `root`, at most `max_rows`, with GETBULK.
    pub async fn walk(&mut self, root: &Oid, max_rows: usize) -> SnmpResult<Vec<(Oid, Value)>> {
        let mut rows = Vec::new();
        let mut cursor = root.clone();
        while rows.len() < max_rows {
            let room = u32::try_from(max_rows - rows.len()).unwrap_or(BULK_REPETITIONS).min(BULK_REPETITIONS);
            let batch = self.get_bulk(std::slice::from_ref(&cursor), room).await?;
            if batch.is_empty() {
                break;
            }
            for (oid, value) in batch {
                if !oid.starts_with(root) || value == Value::EndOfMibView || oid <= cursor {
                    return Ok(rows);
                }
                cursor = oid.clone();
                rows.push((oid, value));
                if rows.len() >= max_rows {
                    break;
                }
            }
        }
        Ok(rows)
    }
}

fn check_status(pdu: Pdu) -> SnmpResult<Pdu> {
    if pdu.error_status != 0 {
        return Err(SnmpError::Agent(pdu.error_status));
    }
    Ok(pdu)
}
