// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The client, the poller and the MAC table against a fake SNMP agent on 127.0.0.1 (random
//! port), plus the never-SET check over the sources.

use super::ber::{self, Oid, Reader, Value, TAG_OCTET_STRING, TAG_SEQUENCE};
use super::client::{Credentials, Session, SnmpError, Target};
use super::pdu;
use super::usm::{self, AuthProto, Engine, UsmUser};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

fn oid(text: &str) -> Oid {
    Oid::parse(text).unwrap()
}

type Mib = BTreeMap<Oid, Value>;

/// What the fake agent saw.
#[derive(Default)]
struct Seen {
    requests: AtomicUsize,
    /// PDU tags of every request.
    tags: std::sync::Mutex<Vec<u8>>,
}

struct V3Agent {
    engine: Engine,
    user: UsmUser,
}

fn answer_pdu(tag: u8, request_id: i64, non_rep: i64, max_rep: i64, oids: &[Oid], mib: &Mib, broken_walk: bool) -> Vec<(Oid, Value)> {
    let next = |o: &Oid| -> (Oid, Value) {
        if broken_walk {
            // a broken agent that always answers the same OID
            return (oid("1.3.6.1.2.1.2.2.1.2.1"), Value::OctetString(b"loop".to_vec()));
        }
        mib.range((std::ops::Bound::Excluded(o.clone()), std::ops::Bound::Unbounded))
            .next()
            .map(|(k, v)| (k.clone(), v.clone()))
            .unwrap_or_else(|| (o.clone(), Value::EndOfMibView))
    };
    let _ = request_id;
    match tag {
        0xA0 => oids.iter().map(|o| (o.clone(), mib.get(o).cloned().unwrap_or(Value::NoSuchObject))).collect(),
        0xA1 => oids.iter().map(next).collect(),
        0xA5 => {
            let mut out = Vec::new();
            let non_rep = non_rep.max(0) as usize;
            for o in oids.iter().take(non_rep) {
                out.push(next(o));
            }
            for o in oids.iter().skip(non_rep) {
                let mut cursor = o.clone();
                for _ in 0..max_rep.clamp(0, 50) {
                    let (k, v) = next(&cursor);
                    let end = v == Value::EndOfMibView;
                    out.push((k.clone(), v));
                    if end {
                        break;
                    }
                    cursor = k;
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

fn encode_response_pdu(request_id: i64, varbinds: &[(Oid, Value)]) -> Vec<u8> {
    let mut list = Vec::new();
    for (o, v) in varbinds {
        let mut vb = Vec::new();
        ber::encode_oid(&mut vb, o);
        ber::encode_value(&mut vb, v);
        ber::encode_tlv(&mut list, TAG_SEQUENCE, &vb);
    }
    let mut body = Vec::new();
    ber::encode_integer(&mut body, request_id);
    ber::encode_integer(&mut body, 0);
    ber::encode_integer(&mut body, 0);
    ber::encode_tlv(&mut body, TAG_SEQUENCE, &list);
    let mut out = Vec::new();
    ber::encode_tlv(&mut out, pdu::TAG_RESPONSE, &body);
    out
}

/// (tag, request id, second, third, oids) of a request PDU.
fn parse_request(reader: &mut Reader) -> Option<(u8, i64, i64, i64, Vec<Oid>)> {
    let (tag, mut p) = reader.enter_any().ok()?;
    let (rid, a, b) = (p.integer().ok()?, p.integer().ok()?, p.integer().ok()?);
    let mut list = p.enter(TAG_SEQUENCE).ok()?;
    let mut oids = Vec::new();
    while !list.is_empty() {
        let mut vb = list.enter(TAG_SEQUENCE).ok()?;
        oids.push(vb.oid().ok()?);
    }
    Some((tag, rid, a, b, oids))
}

fn handle_v2c(buf: &[u8], community: &[u8], mib: &Mib, seen: &Seen, broken: bool) -> Option<Vec<u8>> {
    let mut outer = Reader::new(buf);
    let mut msg = outer.enter(TAG_SEQUENCE).ok()?;
    let version = msg.integer().ok()?;
    if msg.octets().ok()? != community {
        return None; // wrong community: agents stay silent
    }
    let (tag, rid, a, b, oids) = parse_request(&mut msg)?;
    seen.tags.lock().unwrap().push(tag);
    let vbs = answer_pdu(tag, rid, a, b, &oids, mib, broken);
    let mut body = Vec::new();
    ber::encode_integer(&mut body, version);
    ber::encode_tlv(&mut body, TAG_OCTET_STRING, community);
    body.extend_from_slice(&encode_response_pdu(rid, &vbs));
    let mut out = Vec::new();
    ber::encode_tlv(&mut out, TAG_SEQUENCE, &body);
    Some(out)
}

fn handle_v3(buf: &[u8], agent: &V3Agent, mib: &Mib, seen: &Seen) -> Option<Vec<u8>> {
    let msg = usm::decode_message(buf).ok()?;
    if msg.security.engine_id.is_empty() {
        // discovery: report usmStatsUnknownEngineIDs with our engine
        let vbs = [(oid(usm::UNKNOWN_ENGINE_IDS), Value::Counter32(1))];
        return Some(usm::encode_agent_reply(msg.msg_id, &agent.engine, None, pdu::TAG_REPORT, 0, &vbs, [0; 8]));
    }
    if !usm::verify(buf, &msg, &agent.user) {
        return None;
    }
    let usm::ScopedData::Encrypted(cipher) = &msg.data else { return None };
    // the agent side of RFC 3826, written out here so the test does not reuse the client's code
    use cfb_mode::cipher::{AsyncStreamCipher, KeyIvInit};
    let mut iv = [0u8; 16];
    iv[..4].copy_from_slice(&msg.security.boots.to_be_bytes());
    iv[4..8].copy_from_slice(&msg.security.time.to_be_bytes());
    iv[8..].copy_from_slice(&msg.security.priv_params);
    let key: [u8; 16] = agent.user.priv_key[..16].try_into().unwrap();
    let mut plain = cipher.clone();
    cfb_mode::Decryptor::<aes::Aes128>::new(&key.into(), &iv.into()).decrypt(&mut plain);
    let mut r = Reader::new(&plain);
    let mut scoped = r.enter(TAG_SEQUENCE).ok()?;
    scoped.octets().ok()?;
    scoped.octets().ok()?;
    let (tag, rid, a, b, oids) = parse_request(&mut scoped)?;
    seen.tags.lock().unwrap().push(tag);
    let vbs = answer_pdu(tag, rid, a, b, &oids, mib, false);
    Some(usm::encode_agent_reply(msg.msg_id, &agent.engine, Some(&agent.user), pdu::TAG_RESPONSE, rid, &vbs, *b"agentsal"))
}

async fn fake_agent(mib: Mib, community: &'static [u8], v3: Option<V3Agent>, broken: bool) -> (SocketAddr, Arc<Seen>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let seen2 = seen.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else { break };
            seen2.requests.fetch_add(1, Ordering::Relaxed);
            let reply = match pdu::message_version(&buf[..n]) {
                Ok(3) => v3.as_ref().and_then(|a| handle_v3(&buf[..n], a, &mib, &seen2)),
                Ok(_) => handle_v2c(&buf[..n], community, &mib, &seen2, broken),
                Err(_) => None,
            };
            if let Some(reply) = reply {
                let _ = socket.send_to(&reply, from).await;
            }
        }
    });
    (addr, seen)
}

fn switch_mib() -> Mib {
    let mut mib = Mib::new();
    mib.insert(oid("1.3.6.1.2.1.1.1.0"), Value::OctetString(b"Test switch <script>".to_vec()));
    mib.insert(oid("1.3.6.1.2.1.1.2.0"), Value::Oid(oid("1.3.6.1.4.1.99999.1")));
    mib.insert(oid("1.3.6.1.2.1.1.3.0"), Value::TimeTicks(123_400));
    mib.insert(oid("1.3.6.1.2.1.1.5.0"), Value::OctetString(b"sw-core".to_vec()));
    for i in 1..=3u32 {
        mib.insert(oid("1.3.6.1.2.1.2.2.1.2").child(&[i]), Value::OctetString(format!("port{i}").into_bytes()));
        mib.insert(oid("1.3.6.1.2.1.2.2.1.8").child(&[i]), Value::Integer(1));
        mib.insert(oid("1.3.6.1.2.1.2.2.1.14").child(&[i]), Value::Counter32(i));
        mib.insert(oid("1.3.6.1.2.1.31.1.1.1.1").child(&[i]), Value::OctetString(format!("Gi0/{i}").into_bytes()));
        mib.insert(oid("1.3.6.1.2.1.31.1.1.1.6").child(&[i]), Value::Counter64(u64::from(i) * 1000));
        mib.insert(oid("1.3.6.1.2.1.17.1.4.1.2").child(&[i]), Value::Integer(i64::from(i)));
    }
    mib.insert(oid("1.3.6.1.2.1.17.1.2.0"), Value::Integer(3));
    // two MACs on port 1 (access), the same MAC also seen on port 3 with others (uplink)
    mib.insert(oid("1.3.6.1.2.1.17.4.3.1.2").child(&[0, 0x11, 0x22, 0x33, 0x44, 0x55]), Value::Integer(1));
    mib.insert(oid("1.3.6.1.2.1.17.4.3.1.2").child(&[0, 0x11, 0x22, 0x33, 0x44, 0x66]), Value::Integer(3));
    mib.insert(oid("1.3.6.1.2.1.17.4.3.1.2").child(&[0, 0x11, 0x22, 0x33, 0x44, 0x77]), Value::Integer(3));
    mib
}

fn fast(addr: SocketAddr, credentials: Credentials) -> Target {
    Target { addr, credentials, timeout: Duration::from_millis(300), retries: 0 }
}

#[tokio::test]
async fn v2c_get_getnext_and_walk() {
    let (addr, seen) = fake_agent(switch_mib(), b"public", None, false).await;
    let mut s = Session::open(fast(addr, Credentials::V2c { community: "public".into() })).await.unwrap();
    let got = s.get(&[oid("1.3.6.1.2.1.1.5.0"), oid("1.3.6.1.2.1.1.9.0")]).await.unwrap();
    assert_eq!(got[0].1, Value::OctetString(b"sw-core".to_vec()));
    assert_eq!(got[1].1, Value::NoSuchObject);
    let next = s.get_next(&[oid("1.3.6.1.2.1.1.1")]).await.unwrap();
    assert_eq!(next[0].0, oid("1.3.6.1.2.1.1.1.0"));
    let rows = s.walk(&oid("1.3.6.1.2.1.31.1.1.1.1"), 100).await.unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(s.walk(&oid("1.3.6.1.2.1.31.1.1.1.1"), 2).await.unwrap().len(), 2);
    let tags = seen.tags.lock().unwrap().clone();
    assert!(tags.iter().all(|t| [0xA0, 0xA1, 0xA5].contains(t)), "{tags:?}");
}

#[tokio::test]
async fn wrong_community_times_out() {
    let (addr, _) = fake_agent(switch_mib(), b"public", None, false).await;
    let mut s = Session::open(fast(addr, Credentials::V2c { community: "private".into() })).await.unwrap();
    assert_eq!(s.get(&[oid("1.3.6.1.2.1.1.5.0")]).await, Err(SnmpError::Timeout));
}

#[tokio::test]
async fn a_looping_agent_cannot_keep_the_walk_going() {
    let (addr, seen) = fake_agent(switch_mib(), b"public", None, true).await;
    let mut s = Session::open(fast(addr, Credentials::V2c { community: "public".into() })).await.unwrap();
    let rows = s.walk(&oid("1.3.6.1.2.1.2.2.1.2"), 1000).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(seen.requests.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn v3_auth_priv_get_and_walk() {
    let engine = Engine { id: b"\x80\x00\x1f\x88\x04fake".to_vec(), boots: 2, time: 1000 };
    let user = UsmUser::localize("omnia", AuthProto::Sha256, "authpassword", "privpassword", &engine.id);
    let (addr, seen) = fake_agent(switch_mib(), b"unused", Some(V3Agent { engine, user }), false).await;
    let creds = Credentials::V3 { user: "omnia".into(), auth: AuthProto::Sha256, auth_password: "authpassword".into(), priv_password: "privpassword".into() };
    let mut s = Session::open(fast(addr, creds)).await.unwrap();
    let got = s.get(&[oid("1.3.6.1.2.1.1.5.0")]).await.unwrap();
    assert_eq!(got[0].1, Value::OctetString(b"sw-core".to_vec()));
    assert_eq!(s.walk(&oid("1.3.6.1.2.1.2.2.1.8"), 50).await.unwrap().len(), 3);
    assert!(seen.tags.lock().unwrap().iter().all(|t| [0xA0, 0xA1, 0xA5].contains(t)));
    let wrong = Credentials::V3 { user: "omnia".into(), auth: AuthProto::Sha256, auth_password: "wrongpassword".into(), priv_password: "privpassword".into() };
    let mut bad = Session::open(fast(addr, wrong)).await.unwrap();
    assert_eq!(bad.get(&[oid("1.3.6.1.2.1.1.5.0")]).await, Err(SnmpError::Timeout));
}

async fn memory_pool() -> sqlx::SqlitePool {
    let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
    sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&pool).await.unwrap();
    super::store::ensure_tables(&pool).await.unwrap();
    pool
}

#[tokio::test]
async fn poll_picks_the_switch_template_and_fills_the_mac_table() {
    let (addr, seen) = fake_agent(switch_mib(), b"public", None, false).await;
    let pool = memory_pool().await;
    let fields = super::store::DeviceFields {
        name: "Core switch".into(),
        ip: addr.ip().to_string(),
        port: i64::from(addr.port()),
        version: "v2c".into(),
        community_enc: Some(crate::secret_box::seal("public")),
        v3_user: String::new(),
        v3_auth_proto: "sha".into(),
        v3_auth_enc: None,
        v3_priv_enc: None,
        template_override: None,
        mac_table: true,
        enabled: true,
    };
    let id = super::store::insert_device(&pool, &fields).await.unwrap();
    let device = super::store::device(&pool, id).await.unwrap().unwrap();
    // secrets are never in the API answer
    let public = device.public_json().to_string();
    assert!(!public.contains("sb1:") && public.contains(r#""community":{"set":true}"#), "{public}");
    let set = super::templates::load_dir(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join(super::templates::TEMPLATES_DIR));
    assert_eq!(super::poller::poll_device(&pool, &set, false, &device).await, "ok");
    let device = super::store::device(&pool, id).await.unwrap().unwrap();
    assert_eq!((device.last_status.as_str(), device.template_id.as_str(), device.sys_name.as_str()), ("ok", "switch", "sw-core"));
    let values: serde_json::Value = serde_json::from_str(&device.last_values_json).unwrap();
    assert_eq!(values["metrics"]["sys.uptime_s"], 1234.0);
    assert_eq!(values["metrics"]["if.2.oper_status"], 1.0);
    assert_eq!(values["labels"]["3"], "Gi0/3");
    // the readings reach the metrics store, keyed by the device address
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM metric_samples_min WHERE source = 'snmp' AND target = ? AND metric = 'sys.uptime_s'")
        .bind(format!("ip:{}", device.ip))
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 1);
    let access = super::switch_port_of(&pool, "00-11-22-33-44-55").await.unwrap();
    assert_eq!((access.switch_device_id, access.port_index, access.port_name.as_str(), access.switch_name.as_str()), (id, 1, "Gi0/1", "Core switch"));
    assert_eq!(super::switch_port_of(&pool, "00:11:22:33:44:66").await.unwrap().port_index, 3);
    assert!(super::switch_port_of(&pool, "00:11:22:33:44:99").await.is_none());
    assert!(super::switch_port_of(&pool, "not a mac").await.is_none());
    assert!(seen.tags.lock().unwrap().iter().all(|t| [0xA0, 0xA1, 0xA5].contains(t)));
    // a second read 'busy'-guards and rate state work across polls
    assert_eq!(super::poller::poll_device(&pool, &set, false, &device).await, "ok");
    super::poller::forget_device(id);
}

#[tokio::test]
async fn unreachable_device_records_a_timeout() {
    // a socket that never answers
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = silent.local_addr().unwrap();
    let mut s = Session::open(fast(addr, Credentials::V2c { community: "public".into() })).await.unwrap();
    assert_eq!(s.get(&[oid("1.3.6.1.2.1.1.5.0")]).await, Err(SnmpError::Timeout));
    drop(silent);
}

/// The technical card's autofill (session 4e A): one GET of the system group, then the ENTITY-MIB
/// chassis row at index 1 (not a chassis here) and 1001; never a walk.
#[tokio::test]
async fn asset_card_reads_the_system_group_and_the_entity_chassis_only() {
    let mut mib = Mib::new();
    let descr = "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E4, RELEASE SOFTWARE (fc2)\r\nTechnical Support";
    mib.insert(oid("1.3.6.1.2.1.1.1.0"), Value::OctetString(descr.as_bytes().to_vec()));
    mib.insert(oid("1.3.6.1.2.1.1.5.0"), Value::OctetString(b"sw-core\x1b[31m".to_vec()));
    mib.insert(oid("1.3.6.1.2.1.1.6.0"), Value::OctetString(b"Building A, rack 2".to_vec()));
    // index 1 is a stack (class 11), the chassis of the first member is 1001
    mib.insert(oid("1.3.6.1.2.1.47.1.1.1.1.5.1"), Value::Integer(11));
    mib.insert(oid("1.3.6.1.2.1.47.1.1.1.1.13.1"), Value::OctetString(b"stack".to_vec()));
    mib.insert(oid("1.3.6.1.2.1.47.1.1.1.1.5.1001"), Value::Integer(3));
    mib.insert(oid("1.3.6.1.2.1.47.1.1.1.1.10.1001"), Value::OctetString(b"15.2(7)E4".to_vec()));
    mib.insert(oid("1.3.6.1.2.1.47.1.1.1.1.11.1001"), Value::OctetString(b"FOC1234X0AB".to_vec()));
    mib.insert(oid("1.3.6.1.2.1.47.1.1.1.1.13.1001"), Value::OctetString(b"WS-C2960X-48FPD-L".to_vec()));
    let (addr, seen) = fake_agent(mib, b"public", None, false).await;
    let mut s = Session::open(fast(addr, Credentials::V2c { community: "public".into() })).await.unwrap();
    let facts = crate::asset_profiles::autofill::read_facts(&mut s).await.unwrap();
    assert!(facts.sys_descr.starts_with("Cisco IOS Software, C2960X"));
    assert_eq!(facts.sys_name.as_deref(), Some("sw-core [31m"));
    assert_eq!(facts.sys_location.as_deref(), Some("Building A, rack 2"));
    assert_eq!(facts.ent_model.as_deref(), Some("WS-C2960X-48FPD-L"));
    assert_eq!(facts.ent_serial.as_deref(), Some("FOC1234X0AB"));
    assert_eq!(facts.ent_software.as_deref(), Some("15.2(7)E4"));
    assert_eq!(seen.requests.load(Ordering::Relaxed), 3);
    assert!(seen.tags.lock().unwrap().iter().all(|t| *t == 0xA0), "GET only");

    // a device without ENTITY-MIB keeps its system values, after two more GETs at most
    let (addr, seen) = fake_agent(switch_mib(), b"public", None, false).await;
    let mut s = Session::open(fast(addr, Credentials::V2c { community: "public".into() })).await.unwrap();
    let facts = crate::asset_profiles::autofill::read_facts(&mut s).await.unwrap();
    assert_eq!((facts.sys_name.as_deref(), facts.sys_location, facts.ent_model), (Some("sw-core"), None, None));
    assert_eq!(seen.requests.load(Ordering::Relaxed), 3);
}

/// Omnia never writes to a device: no SetRequest tag, name or builder in the SNMP sources.
#[test]
fn there_is_no_set_code_path() {
    let sources = [
        ("ber.rs", include_str!("ber.rs")),
        ("pdu.rs", include_str!("pdu.rs")),
        ("usm.rs", include_str!("usm.rs")),
        ("client.rs", include_str!("client.rs")),
        ("poller.rs", include_str!("poller.rs")),
        ("bridge.rs", include_str!("bridge.rs")),
        ("trap.rs", include_str!("trap.rs")),
        ("routes.rs", include_str!("routes.rs")),
        ("store.rs", include_str!("store.rs")),
        ("templates.rs", include_str!("templates.rs")),
        ("mod.rs", include_str!("mod.rs")),
    ];
    let set_tag = format!("0x{}3", "A");
    let forbidden = [set_tag.as_str(), "0xa3", concat!("Set", "Request"), concat!("set", "_request"), concat!("Request::", "Set")];
    for (file, text) in sources {
        // pdu.rs tests feed a SET PDU to the decoder to prove it is refused: only the code counts
        let code = text.split("#[cfg(test)]").next().unwrap_or(text);
        for word in forbidden {
            assert!(!code.contains(word), "{file} contains {word}");
        }
    }
    // the only request kinds
    for request in [pdu::Request::Get, pdu::Request::GetNext, pdu::Request::GetBulk { non_repeaters: 0, max_repetitions: 1 }] {
        assert_ne!(request.tag(), 0xA3);
    }
}
