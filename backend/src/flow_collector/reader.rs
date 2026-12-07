// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! A bounds-checked big-endian reader over one received datagram, and the flow record every
//! decoder produces. Every read returns `None` past the end: the decoders never index a slice
//! directly, so hostile bytes can only end a decode early, never panic it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One flow (or one sampled packet, already scaled by the sampling rate).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowRecord {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub bytes: u64,
    pub packets: u64,
}

/// Why a datagram was not (fully) decoded. Only counted, never shown with packet content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    Truncated,
    BadVersion,
    BadLength,
}

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    pub fn skip(&mut self, n: usize) -> Option<()> {
        self.bytes(n).map(|_| ())
    }

    /// A sub-reader over the next `n` bytes (a set, a sample, a record), advancing past them.
    pub fn sub(&mut self, n: usize) -> Option<Reader<'a>> {
        self.bytes(n).map(Reader::new)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.bytes(1).map(|b| b[0])
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.bytes(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.bytes(4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64(&mut self) -> Option<u64> {
        self.bytes(8).map(|b| u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    pub fn ipv4(&mut self) -> Option<Ipv4Addr> {
        self.bytes(4).map(|b| Ipv4Addr::new(b[0], b[1], b[2], b[3]))
    }

    pub fn ipv6(&mut self) -> Option<Ipv6Addr> {
        self.bytes(16).and_then(ipv6_of)
    }
}

/// An unsigned big-endian integer of 1 to 8 bytes (NetFlow v9/IPFIX reduced-size encoding).
pub fn uint_of(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }
    Some(bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
}

pub fn ipv4_of(bytes: &[u8]) -> Option<Ipv4Addr> {
    let b: [u8; 4] = bytes.try_into().ok()?;
    Some(Ipv4Addr::from(b))
}

pub fn ipv6_of(bytes: &[u8]) -> Option<Ipv6Addr> {
    let b: [u8; 16] = bytes.try_into().ok()?;
    Some(Ipv6Addr::from(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_stop_at_the_end() {
        let mut r = Reader::new(&[0, 1, 2]);
        assert_eq!(r.u16(), Some(1));
        assert_eq!(r.u16(), None);
        assert_eq!(r.u8(), Some(2));
        assert_eq!(r.u8(), None);
        assert!(Reader::new(&[1]).bytes(usize::MAX).is_none());
        assert!(Reader::new(&[1, 2]).sub(3).is_none());
    }

    #[test]
    fn reduced_size_integers() {
        assert_eq!(uint_of(&[1, 0]), Some(256));
        assert_eq!(uint_of(&[0xff; 8]), Some(u64::MAX));
        assert_eq!(uint_of(&[]), None);
        assert_eq!(uint_of(&[0; 9]), None);
    }
}
