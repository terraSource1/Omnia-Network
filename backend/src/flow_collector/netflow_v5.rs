// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! NetFlow v5 (Cisco): a 24-byte header and up to 30 fixed 48-byte records.

use super::reader::{DecodeError, FlowRecord, Reader};
use std::net::IpAddr;

pub const VERSION: u16 = 5;
const HEADER_LEN: usize = 24;
const RECORD_LEN: usize = 48;
/// The protocol allows at most 30 records per datagram.
const MAX_RECORDS: usize = 30;

pub fn decode(buf: &[u8]) -> Result<Vec<FlowRecord>, DecodeError> {
    let mut r = Reader::new(buf);
    if r.u16().ok_or(DecodeError::Truncated)? != VERSION {
        return Err(DecodeError::BadVersion);
    }
    let count = usize::from(r.u16().ok_or(DecodeError::Truncated)?);
    if count == 0 || count > MAX_RECORDS {
        return Err(DecodeError::BadLength);
    }
    // sys_uptime, unix_secs, unix_nsecs, flow_sequence, engine type/id
    r.skip(HEADER_LEN - 4 - 2).ok_or(DecodeError::Truncated)?;
    // top 2 bits: sampling mode, low 14 bits: interval (0 or 1 = every packet)
    let interval = u64::from(r.u16().ok_or(DecodeError::Truncated)? & 0x3fff).max(1);
    if r.remaining() < count * RECORD_LEN {
        return Err(DecodeError::Truncated);
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mut rec = r.sub(RECORD_LEN).ok_or(DecodeError::Truncated)?;
        out.push(record(&mut rec, interval).ok_or(DecodeError::Truncated)?);
    }
    Ok(out)
}

fn record(r: &mut Reader, interval: u64) -> Option<FlowRecord> {
    let src = r.ipv4()?;
    let dst = r.ipv4()?;
    r.skip(4 + 2 + 2)?; // nexthop, input, output
    let packets = u64::from(r.u32()?);
    let bytes = u64::from(r.u32()?);
    r.skip(8)?; // first, last
    let src_port = r.u16()?;
    let dst_port = r.u16()?;
    r.skip(2)?; // pad1, tcp_flags
    let proto = r.u8()?;
    Some(FlowRecord {
        src: IpAddr::V4(src),
        dst: IpAddr::V4(dst),
        src_port,
        dst_port,
        proto,
        bytes: bytes.saturating_mul(interval),
        packets: packets.saturating_mul(interval),
    })
}

/// A v5 datagram for the tests (records: src, dst, src_port, dst_port, proto, packets, bytes).
#[cfg(test)]
pub fn build(records: &[([u8; 4], [u8; 4], u16, u16, u8, u32, u32)], interval: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&(records.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0; 18]);
    out.extend_from_slice(&interval.to_be_bytes());
    for (src, dst, sp, dp, proto, pkts, bytes) in records {
        out.extend_from_slice(src);
        out.extend_from_slice(dst);
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&pkts.to_be_bytes());
        out.extend_from_slice(&bytes.to_be_bytes());
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&sp.to_be_bytes());
        out.extend_from_slice(&dp.to_be_bytes());
        out.extend_from_slice(&[0, 0x18, *proto, 0]);
        out.extend_from_slice(&[0; 8]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_records_and_applies_sampling() {
        let buf = build(&[([10, 0, 0, 5], [10, 0, 0, 9], 50000, 502, 6, 3, 180), ([10, 0, 0, 9], [10, 0, 0, 5], 502, 50000, 6, 2, 120)], 0);
        let flows = decode(&buf).unwrap();
        assert_eq!(flows.len(), 2);
        assert_eq!(flows[0].src, "10.0.0.5".parse::<IpAddr>().unwrap());
        assert_eq!((flows[0].dst_port, flows[0].proto, flows[0].bytes, flows[0].packets), (502, 6, 180, 3));
        let sampled = decode(&build(&[([1, 1, 1, 1], [2, 2, 2, 2], 1, 2, 17, 1, 100)], 0x4000 | 10)).unwrap();
        assert_eq!((sampled[0].bytes, sampled[0].packets), (1000, 10));
    }

    #[test]
    fn refuses_bad_headers() {
        let mut buf = build(&[([1, 1, 1, 1], [2, 2, 2, 2], 1, 2, 17, 1, 100)], 0);
        assert_eq!(decode(&buf[..buf.len() - 1]), Err(DecodeError::Truncated));
        buf[3] = 31;
        assert_eq!(decode(&buf), Err(DecodeError::BadLength));
        buf[1] = 9;
        assert_eq!(decode(&buf), Err(DecodeError::BadVersion));
        assert_eq!(decode(&[]), Err(DecodeError::Truncated));
    }
}
