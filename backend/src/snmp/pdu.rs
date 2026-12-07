// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! SNMP PDUs (RFC 3416) and the community-based messages of v1/v2c (RFC 1901).
//!
//! Read only: the encoder knows three request types, GetRequest, GetNextRequest and
//! GetBulkRequest. There is no SET request type here, not even as a constant: `Request` is the
//! only way to build a PDU and the never-SET test (`snmp/tests.rs`) checks the sources. The decoder accepts
//! what an agent sends back or pushes to a manager (Response, Report, Trap, InformRequest,
//! v1 Trap) and refuses every other PDU type.

use super::ber::{self, DecodeError, DecodeResult, Oid, Reader, Value, TAG_INTEGER, TAG_OCTET_STRING, TAG_SEQUENCE};

const TAG_GET: u8 = 0xA0;
const TAG_GET_NEXT: u8 = 0xA1;
const TAG_GET_BULK: u8 = 0xA5;
pub const TAG_RESPONSE: u8 = 0xA2;
pub const TAG_TRAP_V1: u8 = 0xA4;
pub const TAG_INFORM: u8 = 0xA6;
pub const TAG_TRAP_V2: u8 = 0xA7;
pub const TAG_REPORT: u8 = 0xA8;

pub const VERSION_1: i64 = 0;
pub const VERSION_2C: i64 = 1;
pub const VERSION_3: i64 = 3;

/// Varbinds kept from one received PDU; the rest is dropped.
pub const MAX_VARBINDS: usize = 256;

/// The only requests Omnia sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    Get,
    GetNext,
    GetBulk { non_repeaters: u32, max_repetitions: u32 },
}

impl Request {
    pub fn tag(self) -> u8 {
        match self {
            Request::Get => TAG_GET,
            Request::GetNext => TAG_GET_NEXT,
            Request::GetBulk { .. } => TAG_GET_BULK,
        }
    }
}

/// A request PDU: every varbind carries NULL, as RFC 3416 asks.
pub fn encode_request(out: &mut Vec<u8>, request: Request, request_id: i32, oids: &[Oid]) {
    let (second, third) = match request {
        Request::Get | Request::GetNext => (0, 0),
        Request::GetBulk { non_repeaters, max_repetitions } => (i64::from(non_repeaters), i64::from(max_repetitions)),
    };
    let mut body = Vec::with_capacity(32 + oids.len() * 16);
    ber::encode_integer(&mut body, i64::from(request_id));
    ber::encode_integer(&mut body, second);
    ber::encode_integer(&mut body, third);
    let mut list = Vec::with_capacity(oids.len() * 16);
    for oid in oids {
        let mut vb = Vec::with_capacity(20);
        ber::encode_oid(&mut vb, oid);
        ber::encode_value(&mut vb, &Value::Null);
        ber::encode_tlv(&mut list, TAG_SEQUENCE, &vb);
    }
    ber::encode_tlv(&mut body, TAG_SEQUENCE, &list);
    ber::encode_tlv(out, request.tag(), &body);
}

/// A v1/v2c message around a request.
pub fn encode_community_message(version: i64, community: &[u8], request: Request, request_id: i32, oids: &[Oid]) -> Vec<u8> {
    let mut body = Vec::with_capacity(64 + community.len() + oids.len() * 16);
    ber::encode_integer(&mut body, version);
    ber::encode_tlv(&mut body, TAG_OCTET_STRING, community);
    encode_request(&mut body, request, request_id, oids);
    let mut out = Vec::with_capacity(body.len() + 4);
    ber::encode_tlv(&mut out, TAG_SEQUENCE, &body);
    out
}

/// Response, Report, v2 Trap or Inform.
#[derive(Debug, Clone, PartialEq)]
pub struct Pdu {
    pub tag: u8,
    pub request_id: i64,
    pub error_status: i64,
    pub error_index: i64,
    pub varbinds: Vec<(Oid, Value)>,
}

/// RFC 1157 Trap-PDU.
#[derive(Debug, Clone, PartialEq)]
pub struct TrapV1 {
    pub enterprise: Oid,
    pub agent_addr: [u8; 4],
    pub generic_trap: i64,
    pub specific_trap: i64,
    pub timestamp: u32,
    pub varbinds: Vec<(Oid, Value)>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Received {
    Pdu(Pdu),
    TrapV1(TrapV1),
}

fn varbinds(reader: &mut Reader) -> DecodeResult<Vec<(Oid, Value)>> {
    let mut list = reader.enter(TAG_SEQUENCE)?;
    let mut out = Vec::new();
    while !list.is_empty() {
        let mut vb = list.enter(TAG_SEQUENCE)?;
        let oid = vb.oid()?;
        let value = vb.value()?;
        if out.len() < MAX_VARBINDS {
            out.push((oid, value));
        }
    }
    Ok(out)
}

/// The PDU at the reader (whatever its position in the message).
pub fn decode_pdu(reader: &mut Reader) -> DecodeResult<Received> {
    let (tag, mut pdu) = reader.enter_any()?;
    match tag {
        TAG_RESPONSE | TAG_REPORT | TAG_TRAP_V2 | TAG_INFORM => {
            let request_id = pdu.integer()?;
            let error_status = pdu.integer()?;
            let error_index = pdu.integer()?;
            let varbinds = varbinds(&mut pdu)?;
            Ok(Received::Pdu(Pdu { tag, request_id, error_status, error_index, varbinds }))
        }
        TAG_TRAP_V1 => {
            let enterprise = pdu.oid()?;
            let agent_addr = match pdu.value()? {
                Value::IpAddress(a) => a,
                _ => return Err(DecodeError("v1 trap agent-addr is not an IpAddress")),
            };
            let generic_trap = pdu.integer()?;
            let specific_trap = pdu.integer()?;
            let timestamp = match pdu.value()? {
                Value::TimeTicks(t) => t,
                _ => return Err(DecodeError("v1 trap time-stamp is not TimeTicks")),
            };
            let varbinds = varbinds(&mut pdu)?;
            Ok(Received::TrapV1(TrapV1 { enterprise, agent_addr, generic_trap, specific_trap, timestamp, varbinds }))
        }
        _ => Err(DecodeError("PDU type not accepted")),
    }
}

/// A v1/v2c message: version, community, PDU.
#[derive(Debug, Clone, PartialEq)]
pub struct CommunityMessage {
    pub version: i64,
    pub community: Vec<u8>,
    pub pdu: Received,
}

/// The version field of any SNMP message, to pick the decoder.
pub fn message_version(buf: &[u8]) -> DecodeResult<i64> {
    let mut outer = Reader::new(buf);
    let mut msg = outer.enter(TAG_SEQUENCE)?;
    msg.integer()
}

pub fn decode_community_message(buf: &[u8]) -> DecodeResult<CommunityMessage> {
    let mut outer = Reader::new(buf);
    let mut msg = outer.enter(TAG_SEQUENCE)?;
    let (_, version) = msg.expect(TAG_INTEGER)?;
    let version = ber::decode_signed(version)?;
    if version != VERSION_1 && version != VERSION_2C {
        return Err(DecodeError("not a v1/v2c message"));
    }
    let community = msg.octets()?.to_vec();
    let pdu = decode_pdu(&mut msg)?;
    Ok(CommunityMessage { version, community, pdu })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oid(text: &str) -> Oid {
        Oid::parse(text).unwrap()
    }

    #[test]
    fn get_request_matches_the_reference_bytes() {
        // snmpget -v2c -c public <host> 1.3.6.1.2.1.1.1.0 with request-id 1
        let bytes = encode_community_message(VERSION_2C, b"public", Request::Get, 1, &[oid("1.3.6.1.2.1.1.1.0")]);
        let mut want = vec![0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06];
        want.extend_from_slice(b"public");
        want.extend_from_slice(&[0xA0, 0x19, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0E, 0x30, 0x0C]);
        want.extend_from_slice(&[0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00]);
        assert_eq!(bytes, want);
    }

    #[test]
    fn get_bulk_carries_non_repeaters_and_max_repetitions() {
        let bytes = encode_community_message(VERSION_2C, b"c", Request::GetBulk { non_repeaters: 0, max_repetitions: 20 }, 7, &[oid("1.3.6.1.2.1.2.2.1.2")]);
        let mut r = Reader::new(&bytes);
        let mut msg = r.enter(TAG_SEQUENCE).unwrap();
        assert_eq!(msg.integer().unwrap(), 1);
        assert_eq!(msg.octets().unwrap(), b"c");
        let (tag, mut pdu) = msg.enter_any().unwrap();
        assert_eq!(tag, 0xA5);
        assert_eq!((pdu.integer().unwrap(), pdu.integer().unwrap(), pdu.integer().unwrap()), (7, 0, 20));
    }

    #[test]
    fn response_decodes_with_varbinds() {
        // GetResponse: request-id 1, sysDescr = "Linux"
        let mut want = vec![0x30, 0x2B, 0x02, 0x01, 0x01, 0x04, 0x06];
        want.extend_from_slice(b"public");
        want.extend_from_slice(&[0xA2, 0x1E, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x13, 0x30, 0x11]);
        want.extend_from_slice(&[0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x04, 0x05]);
        want.extend_from_slice(b"Linux");
        let msg = decode_community_message(&want).unwrap();
        assert_eq!(msg.version, VERSION_2C);
        assert_eq!(msg.community, b"public");
        let Received::Pdu(pdu) = msg.pdu else { panic!("not a PDU") };
        assert_eq!(pdu.tag, TAG_RESPONSE);
        assert_eq!(pdu.request_id, 1);
        assert_eq!(pdu.varbinds, vec![(oid("1.3.6.1.2.1.1.1.0"), Value::OctetString(b"Linux".to_vec()))]);
    }

    #[test]
    fn v1_trap_decodes() {
        let mut body = Vec::new();
        ber::encode_oid(&mut body, &oid("1.3.6.1.4.1.8072"));
        ber::encode_value(&mut body, &Value::IpAddress([10, 0, 0, 2]));
        ber::encode_integer(&mut body, 2);
        ber::encode_integer(&mut body, 0);
        ber::encode_value(&mut body, &Value::TimeTicks(500));
        ber::encode_tlv(&mut body, TAG_SEQUENCE, &[]);
        let mut pdu = Vec::new();
        ber::encode_tlv(&mut pdu, TAG_TRAP_V1, &body);
        let mut msg = Vec::new();
        ber::encode_integer(&mut msg, VERSION_1);
        ber::encode_tlv(&mut msg, TAG_OCTET_STRING, b"public");
        msg.extend_from_slice(&pdu);
        let mut out = Vec::new();
        ber::encode_tlv(&mut out, TAG_SEQUENCE, &msg);
        let decoded = decode_community_message(&out).unwrap();
        let Received::TrapV1(trap) = decoded.pdu else { panic!("not a v1 trap") };
        assert_eq!((trap.generic_trap, trap.agent_addr, trap.timestamp), (2, [10, 0, 0, 2], 500));
    }

    #[test]
    fn requests_and_set_pdus_are_not_accepted_as_input() {
        for tag in [0xA0u8, 0xA1, 0xA3, 0xA5, 0xA9, 0x30] {
            let mut body = Vec::new();
            ber::encode_integer(&mut body, 1);
            ber::encode_integer(&mut body, 0);
            ber::encode_integer(&mut body, 0);
            ber::encode_tlv(&mut body, TAG_SEQUENCE, &[]);
            let mut pdu = Vec::new();
            ber::encode_tlv(&mut pdu, tag, &body);
            assert!(decode_pdu(&mut Reader::new(&pdu)).is_err(), "{tag:#x}");
        }
    }

    #[test]
    fn varbinds_are_capped() {
        let mut list = Vec::new();
        for i in 0..(MAX_VARBINDS + 10) {
            let mut vb = Vec::new();
            ber::encode_oid(&mut vb, &oid(&format!("1.3.6.1.{i}")));
            ber::encode_value(&mut vb, &Value::Null);
            ber::encode_tlv(&mut list, TAG_SEQUENCE, &vb);
        }
        let mut body = Vec::new();
        ber::encode_integer(&mut body, 1);
        ber::encode_integer(&mut body, 0);
        ber::encode_integer(&mut body, 0);
        ber::encode_tlv(&mut body, TAG_SEQUENCE, &list);
        let mut pdu = Vec::new();
        ber::encode_tlv(&mut pdu, TAG_TRAP_V2, &body);
        let Received::Pdu(p) = decode_pdu(&mut Reader::new(&pdu)).unwrap() else { panic!() };
        assert_eq!(p.varbinds.len(), MAX_VARBINDS);
    }
}
