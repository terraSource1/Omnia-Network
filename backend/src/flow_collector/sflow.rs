// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! sFlow v5 (sflow.org, sflow_version_5.txt): flow samples (raw packet headers, sampled
//! IPv4/IPv6) and counter samples (generic interface counters), compact and expanded forms.
//! A flow sample stands for `sampling_rate` packets: bytes and packets are scaled by it.

use super::reader::{DecodeError, FlowRecord, Reader};
use std::net::IpAddr;

pub const VERSION: u32 = 5;
/// Samples and records read from one datagram at most.
const MAX_SAMPLES: u32 = 256;
const MAX_RECORDS: u32 = 64;

// sample formats (enterprise 0)
const FLOW_SAMPLE: u32 = 1;
const COUNTER_SAMPLE: u32 = 2;
const FLOW_SAMPLE_EXPANDED: u32 = 3;
const COUNTER_SAMPLE_EXPANDED: u32 = 4;
// flow record formats
const RAW_HEADER: u32 = 1;
const SAMPLED_IPV4: u32 = 3;
const SAMPLED_IPV6: u32 = 4;
// counter record formats
const GENERIC_INTERFACE: u32 = 1;
// raw header protocols
const PROTO_ETHERNET: u32 = 1;
const PROTO_IPV4: u32 = 11;
const PROTO_IPV6: u32 = 12;

/// The counters of one interface of the agent (generic interface counters).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceCounters {
    pub if_index: u32,
    pub speed: u64,
    pub in_octets: u64,
    pub in_errors: u32,
    pub in_discards: u32,
    pub out_octets: u64,
    pub out_errors: u32,
    pub out_discards: u32,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Decoded {
    pub agent: Option<IpAddr>,
    pub flows: Vec<FlowRecord>,
    pub counters: Vec<InterfaceCounters>,
}

pub fn decode(buf: &[u8]) -> Result<Decoded, DecodeError> {
    let mut r = Reader::new(buf);
    if r.u32().ok_or(DecodeError::Truncated)? != VERSION {
        return Err(DecodeError::BadVersion);
    }
    let agent = match r.u32().ok_or(DecodeError::Truncated)? {
        1 => IpAddr::V4(r.ipv4().ok_or(DecodeError::Truncated)?),
        2 => IpAddr::V6(r.ipv6().ok_or(DecodeError::Truncated)?),
        _ => return Err(DecodeError::BadVersion),
    };
    r.skip(12).ok_or(DecodeError::Truncated)?; // sub agent, sequence, uptime
    let samples = r.u32().ok_or(DecodeError::Truncated)?;
    if samples > MAX_SAMPLES {
        return Err(DecodeError::BadLength);
    }
    let mut out = Decoded { agent: Some(agent), ..Decoded::default() };
    for _ in 0..samples {
        let format = r.u32().ok_or(DecodeError::Truncated)?;
        let len = r.u32().ok_or(DecodeError::Truncated)? as usize;
        let mut sample = r.sub(len).ok_or(DecodeError::Truncated)?;
        // samples of other enterprises: skipped (format = enterprise << 12 | format)
        match format {
            FLOW_SAMPLE => flow_sample(&mut sample, false, &mut out.flows),
            FLOW_SAMPLE_EXPANDED => flow_sample(&mut sample, true, &mut out.flows),
            COUNTER_SAMPLE => counter_sample(&mut sample, false, &mut out.counters),
            COUNTER_SAMPLE_EXPANDED => counter_sample(&mut sample, true, &mut out.counters),
            _ => None,
        };
    }
    Ok(out)
}

fn flow_sample(r: &mut Reader, expanded: bool, out: &mut Vec<FlowRecord>) -> Option<()> {
    // sequence, source id (expanded: type + index)
    r.skip(if expanded { 12 } else { 8 })?;
    let rate = u64::from(r.u32()?).max(1);
    // pool, drops, input, output (expanded: format + value each)
    r.skip(if expanded { 24 } else { 16 })?;
    let records = r.u32()?.min(MAX_RECORDS);
    for _ in 0..records {
        let format = r.u32()?;
        let len = r.u32()? as usize;
        let mut rec = r.sub(len)?;
        let sampled = match format {
            RAW_HEADER => raw_header(&mut rec),
            SAMPLED_IPV4 => sampled_ip(&mut rec, false),
            SAMPLED_IPV6 => sampled_ip(&mut rec, true),
            _ => None,
        };
        if let Some((mut flow, frame_len)) = sampled {
            flow.bytes = frame_len.saturating_mul(rate);
            flow.packets = rate;
            out.push(flow);
            // one packet per sample: the first decodable record describes it
            return Some(());
        }
    }
    Some(())
}

fn sampled_ip(r: &mut Reader, v6: bool) -> Option<(FlowRecord, u64)> {
    let len = u64::from(r.u32()?);
    let proto = r.u32()? as u8;
    let (src, dst) = if v6 { (IpAddr::V6(r.ipv6()?), IpAddr::V6(r.ipv6()?)) } else { (IpAddr::V4(r.ipv4()?), IpAddr::V4(r.ipv4()?)) };
    let src_port = r.u32()? as u16;
    let dst_port = r.u32()? as u16;
    Some((FlowRecord { src, dst, src_port, dst_port, proto, bytes: 0, packets: 0 }, len))
}

fn raw_header(r: &mut Reader) -> Option<(FlowRecord, u64)> {
    let protocol = r.u32()?;
    let frame_len = u64::from(r.u32()?);
    r.skip(4)?; // stripped
    let header_len = r.u32()? as usize;
    let header = r.bytes(header_len.min(r.remaining()))?;
    let flow = match protocol {
        PROTO_ETHERNET => ethernet(header),
        PROTO_IPV4 => ipv4(header),
        PROTO_IPV6 => ipv6(header),
        _ => None,
    }?;
    Some((flow, frame_len))
}

/// Ethernet with up to two VLAN tags.
pub fn ethernet(frame: &[u8]) -> Option<FlowRecord> {
    let mut r = Reader::new(frame);
    r.skip(12)?;
    let mut ethertype = r.u16()?;
    for _ in 0..2 {
        if ethertype != 0x8100 && ethertype != 0x88a8 {
            break;
        }
        r.skip(2)?;
        ethertype = r.u16()?;
    }
    let rest = r.bytes(r.remaining())?;
    match ethertype {
        0x0800 => ipv4(rest),
        0x86dd => ipv6(rest),
        _ => None,
    }
}

fn ports(proto: u8, fragment: bool, l4: &[u8]) -> (u16, u16) {
    if fragment || !matches!(proto, 6 | 17 | 132) {
        return (0, 0);
    }
    let mut r = Reader::new(l4);
    match (r.u16(), r.u16()) {
        (Some(s), Some(d)) => (s, d),
        _ => (0, 0),
    }
}

fn ipv4(packet: &[u8]) -> Option<FlowRecord> {
    let mut r = Reader::new(packet);
    let first = r.u8()?;
    if first >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(first & 0x0f) * 4;
    r.skip(5)?; // tos, total length, id
    let frag = r.u16()?;
    r.skip(1)?; // ttl
    let proto = r.u8()?;
    r.skip(2)?; // checksum
    let src = r.ipv4()?;
    let dst = r.ipv4()?;
    let fragment = frag & 0x1fff != 0;
    let (src_port, dst_port) = packet.get(ihl.max(20)..).map_or((0, 0), |l4| ports(proto, fragment, l4));
    Some(FlowRecord { src: IpAddr::V4(src), dst: IpAddr::V4(dst), src_port, dst_port, proto, bytes: 0, packets: 0 })
}

fn ipv6(packet: &[u8]) -> Option<FlowRecord> {
    let mut r = Reader::new(packet);
    if r.u8()? >> 4 != 6 {
        return None;
    }
    r.skip(5)?; // traffic class/flow label, payload length
    let next = r.u8()?;
    r.skip(1)?; // hop limit
    let src = r.ipv6()?;
    let dst = r.ipv6()?;
    // extension headers are not followed: ports only when TCP/UDP come first
    let (src_port, dst_port) = packet.get(40..).map_or((0, 0), |l4| ports(next, false, l4));
    Some(FlowRecord { src: IpAddr::V6(src), dst: IpAddr::V6(dst), src_port, dst_port, proto: next, bytes: 0, packets: 0 })
}

fn counter_sample(r: &mut Reader, expanded: bool, out: &mut Vec<InterfaceCounters>) -> Option<()> {
    r.skip(if expanded { 12 } else { 8 })?;
    let records = r.u32()?.min(MAX_RECORDS);
    for _ in 0..records {
        let format = r.u32()?;
        let len = r.u32()? as usize;
        let mut rec = r.sub(len)?;
        if format == GENERIC_INTERFACE {
            if let Some(c) = generic_interface(&mut rec) {
                out.push(c);
            }
        }
    }
    Some(())
}

fn generic_interface(r: &mut Reader) -> Option<InterfaceCounters> {
    let if_index = r.u32()?;
    r.skip(4)?; // type
    let speed = r.u64()?;
    r.skip(8)?; // direction, status
    let in_octets = r.u64()?;
    r.skip(12)?; // unicast, multicast, broadcast packets
    let in_discards = r.u32()?;
    let in_errors = r.u32()?;
    r.skip(4)?; // unknown protocols
    let out_octets = r.u64()?;
    r.skip(12)?;
    let out_discards = r.u32()?;
    let out_errors = r.u32()?;
    Some(InterfaceCounters { if_index, speed, in_octets, in_errors, in_discards, out_octets, out_errors, out_discards })
}

#[cfg(test)]
pub mod build {
    //! sFlow datagrams for the tests.

    fn be(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_be_bytes());
    }

    /// An Ethernet + IPv4 + TCP header of a packet src:sport -> dst:dport.
    pub fn tcp_frame(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let mut f = vec![0u8; 12];
        f.extend_from_slice(&[0x81, 0x00, 0x00, 0x0a]); // one VLAN tag
        f.extend_from_slice(&[0x08, 0x00]);
        f.extend_from_slice(&[0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0]);
        f.extend_from_slice(&src);
        f.extend_from_slice(&dst);
        f.extend_from_slice(&sport.to_be_bytes());
        f.extend_from_slice(&dport.to_be_bytes());
        f.extend_from_slice(&[0; 16]);
        f
    }

    /// One flow sample (rate, frame length, raw header) and one counter sample (if 3).
    pub fn datagram(agent: [u8; 4], rate: u32, frame_len: u32, header: &[u8]) -> Vec<u8> {
        let mut rec = Vec::new();
        be(&mut rec, 1); // ethernet
        be(&mut rec, frame_len);
        be(&mut rec, 4);
        be(&mut rec, header.len() as u32);
        rec.extend_from_slice(header);
        while rec.len() % 4 != 0 {
            rec.push(0);
        }
        let mut flow = Vec::new();
        for v in [1, 3, rate, 1000, 0, 1, 2, 1] {
            be(&mut flow, v);
        }
        be(&mut flow, 1);
        be(&mut flow, rec.len() as u32);
        flow.extend_from_slice(&rec);

        let mut ifc = Vec::new();
        be(&mut ifc, 3);
        be(&mut ifc, 6);
        ifc.extend_from_slice(&1_000_000_000u64.to_be_bytes());
        be(&mut ifc, 1);
        be(&mut ifc, 3);
        ifc.extend_from_slice(&5_000u64.to_be_bytes());
        for v in [1, 2, 3, 4, 5, 6] {
            be(&mut ifc, v);
        }
        ifc.extend_from_slice(&7_000u64.to_be_bytes());
        for v in [1, 2, 3, 8, 9, 0] {
            be(&mut ifc, v);
        }
        let mut counter = Vec::new();
        for v in [1, 3, 1, 1, ifc.len() as u32] {
            be(&mut counter, v);
        }
        counter.extend_from_slice(&ifc);

        let mut out = Vec::new();
        be(&mut out, 5);
        be(&mut out, 1);
        out.extend_from_slice(&agent);
        for v in [0, 1, 1000, 2] {
            be(&mut out, v);
        }
        be(&mut out, 1);
        be(&mut out, flow.len() as u32);
        out.extend_from_slice(&flow);
        be(&mut out, 2);
        be(&mut out, counter.len() as u32);
        out.extend_from_slice(&counter);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_a_sampled_tcp_packet_and_interface_counters() {
        let frame = build::tcp_frame([10, 0, 0, 7], [10, 0, 0, 8], 51000, 102);
        let decoded = decode(&build::datagram([192, 0, 2, 3], 512, 60, &frame)).unwrap();
        assert_eq!(decoded.agent, Some("192.0.2.3".parse().unwrap()));
        assert_eq!(decoded.flows.len(), 1);
        let flow = decoded.flows[0];
        assert_eq!((flow.src_port, flow.dst_port, flow.proto, flow.bytes, flow.packets), (51000, 102, 6, 60 * 512, 512));
        assert_eq!(decoded.counters.len(), 1);
        let c = decoded.counters[0];
        assert_eq!((c.if_index, c.in_octets, c.out_octets, c.in_errors, c.out_discards, c.out_errors), (3, 5_000, 7_000, 5, 8, 9));
    }

    #[test]
    fn fragments_and_other_protocols_have_no_ports() {
        let mut frame = build::tcp_frame([10, 0, 0, 7], [10, 0, 0, 8], 1, 2);
        // the IPv4 header starts at 18 (one VLAN tag); bytes 6-7 hold the fragment offset
        frame[18 + 7] = 5;
        assert_eq!(ethernet(&frame).map(|f| f.dst_port), Some(0));
        // an IPv6 ethertype in front of an IPv4 header is not decoded
        frame[16] = 0x86;
        frame[17] = 0xdd;
        assert!(ethernet(&frame).is_none());
    }

    #[test]
    fn refuses_too_many_samples() {
        let mut buf = build::datagram([192, 0, 2, 3], 1, 60, &[]);
        buf[24..28].copy_from_slice(&1000u32.to_be_bytes());
        assert_eq!(decode(&buf), Err(DecodeError::BadLength));
    }
}
