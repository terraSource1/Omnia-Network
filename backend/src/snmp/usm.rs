// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! SNMPv3 messages with the User-based Security Model (RFC 3414): key localisation, HMAC-SHA-96
//! (RFC 3414) and HMAC-SHA-256-192 (RFC 7860) authentication, AES-128-CFB privacy (RFC 3826).
//! Omnia always uses authPriv for the requests it sends; the engine discovery request is the
//! only noAuthNoPriv message and carries no varbinds.

use super::ber::{self, DecodeError, DecodeResult, Oid, Reader, TAG_OCTET_STRING, TAG_SEQUENCE};
use super::pdu::{self, Received, Request};
use cfb_mode::cipher::{AsyncStreamCipher, KeyIvInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub const FLAG_AUTH: u8 = 0x01;
pub const FLAG_PRIV: u8 = 0x02;
pub const FLAG_REPORTABLE: u8 = 0x04;
const SECURITY_MODEL_USM: i64 = 3;
pub const MAX_MESSAGE_SIZE: i64 = 65_507;
/// RFC 3414: passwords shorter than 8 characters are refused.
pub const MIN_PASSWORD_LEN: usize = 8;
const PASSWORD_EXPANSION: usize = 1_048_576;
const ENGINE_ID_MAX: usize = 32;

/// usmStats counters an agent reports instead of answering.
pub const NOT_IN_TIME_WINDOWS: &str = "1.3.6.1.6.3.15.1.1.2.0";
pub const UNKNOWN_ENGINE_IDS: &str = "1.3.6.1.6.3.15.1.1.4.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthProto {
    Sha1,
    Sha256,
}

impl AuthProto {
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "sha" | "sha1" | "sha-1" => Some(AuthProto::Sha1),
            "sha256" | "sha-256" => Some(AuthProto::Sha256),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            AuthProto::Sha1 => "sha",
            AuthProto::Sha256 => "sha256",
        }
    }

    fn mac_len(self) -> usize {
        match self {
            AuthProto::Sha1 => 12,
            AuthProto::Sha256 => 24,
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            AuthProto::Sha1 => Sha1::digest(data).to_vec(),
            AuthProto::Sha256 => Sha256::digest(data).to_vec(),
        }
    }

    fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        let full = match self {
            AuthProto::Sha1 => {
                let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC takes any key length");
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
            AuthProto::Sha256 => {
                let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
        };
        full[..self.mac_len()].to_vec()
    }
}

/// RFC 3414 A.2: the password repeated to 1 MiB and hashed (Ku), then localised to the engine
/// (Kul = H(Ku || engineID || Ku)).
pub fn localized_key(proto: AuthProto, password: &[u8], engine_id: &[u8]) -> Vec<u8> {
    let mut expanded = Vec::with_capacity(PASSWORD_EXPANSION);
    if !password.is_empty() {
        while expanded.len() < PASSWORD_EXPANSION {
            let room = PASSWORD_EXPANSION - expanded.len();
            expanded.extend_from_slice(&password[..password.len().min(room)]);
        }
    }
    let ku = proto.hash(&expanded);
    let mut buf = Vec::with_capacity(ku.len() * 2 + engine_id.len());
    buf.extend_from_slice(&ku);
    buf.extend_from_slice(engine_id);
    buf.extend_from_slice(&ku);
    proto.hash(&buf)
}

/// A user with keys already localised to one engine.
#[derive(Clone)]
pub struct UsmUser {
    pub name: Vec<u8>,
    pub auth: AuthProto,
    pub auth_key: Vec<u8>,
    /// AES-128 uses the first 16 bytes.
    pub priv_key: Vec<u8>,
}

impl UsmUser {
    pub fn localize(name: &str, auth: AuthProto, auth_password: &str, priv_password: &str, engine_id: &[u8]) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            auth,
            auth_key: localized_key(auth, auth_password.as_bytes(), engine_id),
            priv_key: localized_key(auth, priv_password.as_bytes(), engine_id),
        }
    }
}

/// What the agent told us about its engine.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Engine {
    pub id: Vec<u8>,
    pub boots: u32,
    pub time: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SecurityParams {
    pub engine_id: Vec<u8>,
    pub boots: u32,
    pub time: u32,
    pub user: Vec<u8>,
    pub auth_params: Vec<u8>,
    pub priv_params: Vec<u8>,
    /// Absolute offset of `auth_params` inside the message (for the HMAC check).
    auth_offset: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ScopedData {
    /// The content of the plain scopedPDU SEQUENCE, decoded by `open`.
    Plain(Vec<u8>),
    Encrypted(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct V3Message {
    pub msg_id: i64,
    pub flags: u8,
    pub security: SecurityParams,
    pub data: ScopedData,
}

fn aes_iv(boots: u32, time: u32, salt: &[u8]) -> DecodeResult<[u8; 16]> {
    if salt.len() != 8 {
        return Err(DecodeError("AES privacy parameters are not 8 bytes"));
    }
    let mut iv = [0u8; 16];
    iv[..4].copy_from_slice(&boots.to_be_bytes());
    iv[4..8].copy_from_slice(&time.to_be_bytes());
    iv[8..].copy_from_slice(salt);
    Ok(iv)
}

fn aes_key(key: &[u8]) -> DecodeResult<[u8; 16]> {
    key.get(..16).and_then(|k| k.try_into().ok()).ok_or(DecodeError("privacy key shorter than 16 bytes"))
}

fn encode_scoped_pdu(context_engine_id: &[u8], request: Request, request_id: i32, oids: &[Oid]) -> Vec<u8> {
    let mut body = Vec::with_capacity(64 + oids.len() * 16);
    ber::encode_tlv(&mut body, TAG_OCTET_STRING, context_engine_id);
    ber::encode_tlv(&mut body, TAG_OCTET_STRING, b"");
    pdu::encode_request(&mut body, request, request_id, oids);
    let mut out = Vec::with_capacity(body.len() + 4);
    ber::encode_tlv(&mut out, TAG_SEQUENCE, &body);
    out
}

fn u32_of(value: i64) -> DecodeResult<u32> {
    u32::try_from(value).map_err(|_| DecodeError("USM counter out of range"))
}

/// The engine discovery request: noAuthNoPriv, empty engine id and user, no varbinds.
pub fn encode_discovery(msg_id: i32, request_id: i32) -> Vec<u8> {
    encode_message(msg_id, &Engine::default(), None, Request::Get, request_id, &[], [0; 8])
}

/// An authPriv request (`user` Some) or the discovery probe (`user` None).
pub fn encode_message(msg_id: i32, engine: &Engine, user: Option<&UsmUser>, request: Request, request_id: i32, oids: &[Oid], salt: [u8; 8]) -> Vec<u8> {
    let scoped = encode_scoped_pdu(&engine.id, request, request_id, oids);
    let (flags, data, priv_params) = match user {
        Some(u) => {
            let mut encrypted = scoped;
            if let (Ok(key), Ok(iv)) = (aes_key(&u.priv_key), aes_iv(engine.boots, engine.time, &salt)) {
                cfb_mode::Encryptor::<aes::Aes128>::new(&key.into(), &iv.into()).encrypt(&mut encrypted);
            }
            let mut data = Vec::with_capacity(encrypted.len() + 4);
            ber::encode_tlv(&mut data, TAG_OCTET_STRING, &encrypted);
            (FLAG_AUTH | FLAG_PRIV | FLAG_REPORTABLE, data, salt.to_vec())
        }
        None => (FLAG_REPORTABLE, scoped, Vec::new()),
    };
    let mut header = Vec::with_capacity(16);
    ber::encode_integer(&mut header, i64::from(msg_id));
    ber::encode_integer(&mut header, MAX_MESSAGE_SIZE);
    ber::encode_tlv(&mut header, TAG_OCTET_STRING, &[flags]);
    ber::encode_integer(&mut header, SECURITY_MODEL_USM);
    let mut usm = Vec::with_capacity(96);
    ber::encode_tlv(&mut usm, TAG_OCTET_STRING, &engine.id);
    ber::encode_integer(&mut usm, i64::from(engine.boots));
    ber::encode_integer(&mut usm, i64::from(engine.time));
    ber::encode_tlv(&mut usm, TAG_OCTET_STRING, user.map_or(&[][..], |u| u.name.as_slice()));
    let placeholder = vec![0u8; user.map_or(0, |u| u.auth.mac_len())];
    ber::encode_tlv(&mut usm, TAG_OCTET_STRING, &placeholder);
    ber::encode_tlv(&mut usm, TAG_OCTET_STRING, &priv_params);
    let mut usm_seq = Vec::with_capacity(usm.len() + 4);
    ber::encode_tlv(&mut usm_seq, TAG_SEQUENCE, &usm);
    let mut body = Vec::with_capacity(32 + usm_seq.len() + data.len());
    ber::encode_integer(&mut body, pdu::VERSION_3);
    ber::encode_tlv(&mut body, TAG_SEQUENCE, &header);
    ber::encode_tlv(&mut body, TAG_OCTET_STRING, &usm_seq);
    body.extend_from_slice(&data);
    let mut out = Vec::with_capacity(body.len() + 4);
    ber::encode_tlv(&mut out, TAG_SEQUENCE, &body);
    if let Some(u) = user {
        // our own encoding always decodes: the offset of the placeholder comes from the parser
        if let Ok(parsed) = decode_message(&out) {
            let mac = u.auth.hmac(&u.auth_key, &out);
            let at = parsed.security.auth_offset;
            out[at..at + mac.len()].copy_from_slice(&mac);
        }
    }
    out
}

/// Parses a v3 message without checking authentication (see `open`).
pub fn decode_message(buf: &[u8]) -> DecodeResult<V3Message> {
    let mut outer = Reader::new(buf);
    let mut msg = outer.enter(TAG_SEQUENCE)?;
    if msg.integer()? != pdu::VERSION_3 {
        return Err(DecodeError("not a v3 message"));
    }
    let mut header = msg.enter(TAG_SEQUENCE)?;
    let msg_id = header.integer()?;
    let _max_size = header.integer()?;
    let flags = *header.octets()?.first().ok_or(DecodeError("empty msgFlags"))?;
    if header.integer()? != SECURITY_MODEL_USM {
        return Err(DecodeError("security model is not USM"));
    }
    let mut sec_outer = msg.enter(TAG_OCTET_STRING)?;
    let mut sec = sec_outer.enter(TAG_SEQUENCE)?;
    let engine_id = sec.octets()?;
    if engine_id.len() > ENGINE_ID_MAX {
        return Err(DecodeError("engine id too long"));
    }
    let boots = u32_of(sec.integer()?)?;
    let time = u32_of(sec.integer()?)?;
    let user = sec.octets()?.to_vec();
    let (auth_offset, auth_params) = sec.expect(TAG_OCTET_STRING)?;
    let priv_params = sec.octets()?.to_vec();
    let security = SecurityParams { engine_id: engine_id.to_vec(), boots, time, user, auth_params: auth_params.to_vec(), priv_params, auth_offset };
    let data = if flags & FLAG_PRIV != 0 {
        ScopedData::Encrypted(msg.octets()?.to_vec())
    } else {
        ScopedData::Plain(msg.expect(TAG_SEQUENCE)?.1.to_vec())
    };
    Ok(V3Message { msg_id, flags, security, data })
}

fn decode_scoped(reader: &mut Reader) -> DecodeResult<Received> {
    decode_scoped_body(&mut reader.enter(TAG_SEQUENCE)?)
}

fn decode_scoped_body(scoped: &mut Reader) -> DecodeResult<Received> {
    let _context_engine_id = scoped.octets()?;
    let _context_name = scoped.octets()?;
    pdu::decode_pdu(scoped)
}

/// Checks the HMAC of `buf` (an authenticated message) with `user`'s key.
pub fn verify(buf: &[u8], msg: &V3Message, user: &UsmUser) -> bool {
    if msg.flags & FLAG_AUTH == 0 || msg.security.auth_params.len() != user.auth.mac_len() || msg.security.user != user.name {
        return false;
    }
    let at = msg.security.auth_offset;
    let mut copy = buf.to_vec();
    copy[at..at + user.auth.mac_len()].fill(0);
    let expected = user.auth.hmac(&user.auth_key, &copy);
    expected.iter().zip(&msg.security.auth_params).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

/// The PDU of `msg`: authenticated and decrypted with `user` when the flags ask for it.
pub fn open(buf: &[u8], msg: &V3Message, user: Option<&UsmUser>) -> DecodeResult<Received> {
    if msg.flags & FLAG_AUTH != 0 {
        let user = user.ok_or(DecodeError("authenticated message without a user"))?;
        if !verify(buf, msg, user) {
            return Err(DecodeError("wrong digest"));
        }
    }
    match &msg.data {
        ScopedData::Plain(body) => decode_scoped_body(&mut Reader::new(body)),
        ScopedData::Encrypted(cipher_text) => {
            let user = user.ok_or(DecodeError("encrypted message without a user"))?;
            if msg.flags & FLAG_AUTH == 0 {
                return Err(DecodeError("privacy without authentication"));
            }
            let key = aes_key(&user.priv_key)?;
            let iv = aes_iv(msg.security.boots, msg.security.time, &msg.security.priv_params)?;
            let mut plain = cipher_text.clone();
            cfb_mode::Decryptor::<aes::Aes128>::new(&key.into(), &iv.into()).decrypt(&mut plain);
            decode_scoped(&mut Reader::new(&plain))
        }
    }
}

/// Only for the tests' fake agent: a Response (or Report) as an agent would build it.
#[cfg(test)]
pub fn encode_agent_reply(msg_id: i64, engine: &Engine, user: Option<&UsmUser>, pdu_tag: u8, request_id: i64, varbinds: &[(Oid, ber::Value)], salt: [u8; 8]) -> Vec<u8> {
    let mut list = Vec::new();
    for (oid, value) in varbinds {
        let mut vb = Vec::new();
        ber::encode_oid(&mut vb, oid);
        ber::encode_value(&mut vb, value);
        ber::encode_tlv(&mut list, TAG_SEQUENCE, &vb);
    }
    let mut body = Vec::new();
    ber::encode_integer(&mut body, request_id);
    ber::encode_integer(&mut body, 0);
    ber::encode_integer(&mut body, 0);
    ber::encode_tlv(&mut body, TAG_SEQUENCE, &list);
    let mut pdu_bytes = Vec::new();
    ber::encode_tlv(&mut pdu_bytes, pdu_tag, &body);
    let mut scoped_body = Vec::new();
    ber::encode_tlv(&mut scoped_body, TAG_OCTET_STRING, &engine.id);
    ber::encode_tlv(&mut scoped_body, TAG_OCTET_STRING, b"");
    scoped_body.extend_from_slice(&pdu_bytes);
    let mut scoped = Vec::new();
    ber::encode_tlv(&mut scoped, TAG_SEQUENCE, &scoped_body);
    let (flags, data, priv_params) = match user {
        Some(u) => {
            let mut enc = scoped;
            cfb_mode::Encryptor::<aes::Aes128>::new(&aes_key(&u.priv_key).unwrap().into(), &aes_iv(engine.boots, engine.time, &salt).unwrap().into()).encrypt(&mut enc);
            let mut data = Vec::new();
            ber::encode_tlv(&mut data, TAG_OCTET_STRING, &enc);
            (FLAG_AUTH | FLAG_PRIV, data, salt.to_vec())
        }
        None => (0, scoped, Vec::new()),
    };
    let mut header = Vec::new();
    ber::encode_integer(&mut header, msg_id);
    ber::encode_integer(&mut header, MAX_MESSAGE_SIZE);
    ber::encode_tlv(&mut header, TAG_OCTET_STRING, &[flags]);
    ber::encode_integer(&mut header, SECURITY_MODEL_USM);
    let mut usm = Vec::new();
    ber::encode_tlv(&mut usm, TAG_OCTET_STRING, &engine.id);
    ber::encode_integer(&mut usm, i64::from(engine.boots));
    ber::encode_integer(&mut usm, i64::from(engine.time));
    ber::encode_tlv(&mut usm, TAG_OCTET_STRING, user.map_or(&[][..], |u| u.name.as_slice()));
    ber::encode_tlv(&mut usm, TAG_OCTET_STRING, &vec![0u8; user.map_or(0, |u| u.auth.mac_len())]);
    ber::encode_tlv(&mut usm, TAG_OCTET_STRING, &priv_params);
    let mut usm_seq = Vec::new();
    ber::encode_tlv(&mut usm_seq, TAG_SEQUENCE, &usm);
    let mut body = Vec::new();
    ber::encode_integer(&mut body, pdu::VERSION_3);
    ber::encode_tlv(&mut body, TAG_SEQUENCE, &header);
    ber::encode_tlv(&mut body, TAG_OCTET_STRING, &usm_seq);
    body.extend_from_slice(&data);
    let mut out = Vec::new();
    ber::encode_tlv(&mut out, TAG_SEQUENCE, &body);
    if let Some(u) = user {
        let parsed = decode_message(&out).unwrap();
        let mac = u.auth.hmac(&u.auth_key, &out);
        let at = parsed.security.auth_offset;
        out[at..at + mac.len()].copy_from_slice(&mac);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snmp::ber::Value;

    #[test]
    fn key_localisation_matches_rfc_3414_a_3_2() {
        // RFC 3414 A.3.2: password "maplesyrup", engine 000000000000000000000002
        let engine = hex::decode("000000000000000000000002").unwrap();
        let key = localized_key(AuthProto::Sha1, b"maplesyrup", &engine);
        assert_eq!(hex::encode(key), "6695febc9288e36282235fc7151f128497b38f3f");
    }

    #[test]
    fn sha256_keys_are_32_bytes_and_bound_to_the_engine() {
        let a = localized_key(AuthProto::Sha256, b"maplesyrup", b"engine-a");
        let b = localized_key(AuthProto::Sha256, b"maplesyrup", b"engine-b");
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
    }

    fn user(engine: &[u8]) -> UsmUser {
        UsmUser::localize("omnia", AuthProto::Sha1, "authpassword", "privpassword", engine)
    }

    #[test]
    fn authpriv_request_round_trips_and_detects_tampering() {
        let engine = Engine { id: b"\x80\x00\x1f\x88\x04omnia".to_vec(), boots: 3, time: 1234 };
        let u = user(&engine.id);
        let oid = Oid::parse("1.3.6.1.2.1.1.5.0").unwrap();
        let bytes = encode_message(42, &engine, Some(&u), Request::Get, 9, &[oid.clone()], *b"saltsalt");
        let msg = decode_message(&bytes).unwrap();
        assert_eq!(msg.msg_id, 42);
        assert_eq!(msg.flags, FLAG_AUTH | FLAG_PRIV | FLAG_REPORTABLE);
        assert!(matches!(msg.data, ScopedData::Encrypted(_)));
        assert!(verify(&bytes, &msg, &u));
        // the plain text is not in the message
        assert!(!bytes.windows(8).any(|w| w == [0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00]));
        let wrong = UsmUser::localize("omnia", AuthProto::Sha1, "otherpassword", "privpassword", &engine.id);
        assert!(!verify(&bytes, &msg, &wrong));
        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        let msg2 = decode_message(&tampered).unwrap();
        assert!(open(&tampered, &msg2, Some(&u)).is_err());
    }

    #[test]
    fn agent_reply_is_authenticated_and_decrypted() {
        let engine = Engine { id: b"\x80\x00\x1f\x88\x04agent".to_vec(), boots: 1, time: 77 };
        let u = UsmUser::localize("omnia", AuthProto::Sha256, "authpassword", "privpassword", &engine.id);
        let oid = Oid::parse("1.3.6.1.2.1.1.5.0").unwrap();
        let reply = encode_agent_reply(5, &engine, Some(&u), pdu::TAG_RESPONSE, 9, &[(oid.clone(), Value::OctetString(b"sw1".to_vec()))], *b"12345678");
        let msg = decode_message(&reply).unwrap();
        let Received::Pdu(p) = open(&reply, &msg, Some(&u)).unwrap() else { panic!() };
        assert_eq!(p.request_id, 9);
        assert_eq!(p.varbinds, vec![(oid, Value::OctetString(b"sw1".to_vec()))]);
        // without the user the encrypted reply cannot be read
        assert!(open(&reply, &msg, None).is_err());
    }

    #[test]
    fn discovery_probe_is_plain_and_reportable() {
        let bytes = encode_discovery(1, 1);
        let msg = decode_message(&bytes).unwrap();
        assert_eq!(msg.flags, FLAG_REPORTABLE);
        assert!(msg.security.engine_id.is_empty() && msg.security.user.is_empty());
        assert!(matches!(msg.data, ScopedData::Plain(_)));
        // a request PDU is never accepted as input, not even a plain one
        assert!(open(&bytes, &msg, None).is_err());
    }

    #[test]
    fn random_bytes_never_panic() {
        let base = encode_discovery(1, 1);
        let mut seed: u64 = 99;
        for _ in 0..5_000 {
            let mut bytes = base.clone();
            for _ in 0..3 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                let at = (seed >> 33) as usize % bytes.len();
                bytes[at] = (seed >> 13) as u8;
            }
            if let Ok(msg) = decode_message(&bytes) {
                let _ = open(&bytes, &msg, None);
            }
        }
    }
}
