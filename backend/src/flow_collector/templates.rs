// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Templates of NetFlow v9 and IPFIX, kept per exporter with hard caps, and the decoding of
//! data records against them (both protocols share the information element numbers).
//!
//! Caps: at most `MAX_FIELDS` fields per template, `per_exporter` templates per exporter and
//! `total` overall; when full, the least recently used template goes. A data record decodes at
//! most `MAX_RECORDS_PER_SET` flows per datagram, so a hostile datagram costs a bounded amount.

use super::reader::{ipv4_of, ipv6_of, uint_of, FlowRecord, Reader};
use std::collections::HashMap;
use std::net::IpAddr;

/// IPFIX variable-length field marker.
pub const VARIABLE: u16 = 0xffff;
const MAX_FIELDS: usize = 64;
/// Flows decoded from one datagram at most.
pub const MAX_RECORDS_PER_DATAGRAM: usize = 4096;

// information elements (RFC 3954 / IANA IPFIX)
const IN_BYTES: u16 = 1;
const IN_PKTS: u16 = 2;
const PROTOCOL: u16 = 4;
const L4_SRC_PORT: u16 = 7;
const IPV4_SRC_ADDR: u16 = 8;
const L4_DST_PORT: u16 = 11;
const IPV4_DST_ADDR: u16 = 12;
const OUT_BYTES: u16 = 23;
const OUT_PKTS: u16 = 24;
const IPV6_SRC_ADDR: u16 = 27;
const IPV6_DST_ADDR: u16 = 28;
const TOTAL_BYTES: u16 = 85;
const TOTAL_PKTS: u16 = 86;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    /// Information element id (the IPFIX enterprise bit removed; enterprise fields get id 0).
    pub id: u16,
    pub len: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    pub fields: Vec<Field>,
}

impl Template {
    /// None when the template cannot describe a record (too many fields, nothing to read).
    pub fn new(fields: Vec<Field>) -> Option<Self> {
        if fields.is_empty() || fields.len() > MAX_FIELDS {
            return None;
        }
        let min_len: usize = fields.iter().map(|f| if f.len == VARIABLE { 1 } else { usize::from(f.len) }).sum();
        // a zero-length record would never consume its set
        (min_len > 0).then_some(Self { fields })
    }

    fn min_len(&self) -> usize {
        self.fields.iter().map(|f| if f.len == VARIABLE { 1 } else { usize::from(f.len) }).sum()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TemplateKey {
    pub exporter: IpAddr,
    pub version: u16,
    /// v9 source id or IPFIX observation domain.
    pub domain: u32,
    pub id: u16,
}

pub struct TemplateCache {
    map: HashMap<TemplateKey, (Template, u64)>,
    tick: u64,
    total: usize,
    per_exporter: usize,
}

impl TemplateCache {
    pub fn new(total: usize, per_exporter: usize) -> Self {
        Self { map: HashMap::new(), tick: 0, total: total.max(1), per_exporter: per_exporter.max(1) }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn get(&mut self, key: &TemplateKey) -> Option<&Template> {
        self.tick += 1;
        let tick = self.tick;
        self.map.get_mut(key).map(|(t, used)| {
            *used = tick;
            &*t
        })
    }

    pub fn remove(&mut self, key: &TemplateKey) {
        self.map.remove(key);
    }

    pub fn insert(&mut self, key: TemplateKey, template: Template) {
        self.tick += 1;
        if !self.map.contains_key(&key) {
            let of_exporter = self.map.keys().filter(|k| k.exporter == key.exporter).count();
            if of_exporter >= self.per_exporter {
                self.evict(|k| k.exporter == key.exporter);
            }
            if self.map.len() >= self.total {
                self.evict(|_| true);
            }
        }
        self.map.insert(key, (template, self.tick));
    }

    fn evict(&mut self, matching: impl Fn(&TemplateKey) -> bool) {
        let oldest = self.map.iter().filter(|(k, _)| matching(k)).min_by_key(|(_, (_, used))| *used).map(|(k, _)| *k);
        if let Some(k) = oldest {
            self.map.remove(&k);
        }
    }
}

/// Decodes the data records of one set against its template, appending to `out` (capped).
/// `ipfix` enables variable-length fields.
pub fn decode_records(set: &mut Reader, template: &Template, ipfix: bool, out: &mut Vec<FlowRecord>) {
    let min_len = template.min_len();
    while set.remaining() >= min_len && out.len() < MAX_RECORDS_PER_DATAGRAM {
        match decode_one(set, template, ipfix) {
            Some(Some(flow)) => out.push(flow),
            Some(None) => {}
            None => return,
        }
    }
}

/// `None`: the set ended inside the record. `Some(None)`: a record without both addresses
/// (options data, layer-2 flows).
fn decode_one(r: &mut Reader, template: &Template, ipfix: bool) -> Option<Option<FlowRecord>> {
    let (mut src, mut dst) = (None, None);
    let (mut src_port, mut dst_port, mut proto) = (0u16, 0u16, 0u8);
    let (mut bytes, mut packets, mut out_bytes, mut out_packets, mut total_bytes, mut total_packets) = (None, None, None, None, None, None);
    for field in &template.fields {
        let len = if field.len == VARIABLE && ipfix {
            match r.u8()? {
                255 => usize::from(r.u16()?),
                n => usize::from(n),
            }
        } else {
            usize::from(field.len)
        };
        let value = r.bytes(len)?;
        match field.id {
            IPV4_SRC_ADDR => src = ipv4_of(value).map(IpAddr::V4).or(src),
            IPV4_DST_ADDR => dst = ipv4_of(value).map(IpAddr::V4).or(dst),
            IPV6_SRC_ADDR => src = ipv6_of(value).map(IpAddr::V6).or(src),
            IPV6_DST_ADDR => dst = ipv6_of(value).map(IpAddr::V6).or(dst),
            L4_SRC_PORT => src_port = uint_of(value).map_or(src_port, |v| v as u16),
            L4_DST_PORT => dst_port = uint_of(value).map_or(dst_port, |v| v as u16),
            PROTOCOL => proto = uint_of(value).map_or(proto, |v| v as u8),
            IN_BYTES => bytes = uint_of(value),
            IN_PKTS => packets = uint_of(value),
            OUT_BYTES => out_bytes = uint_of(value),
            OUT_PKTS => out_packets = uint_of(value),
            TOTAL_BYTES => total_bytes = uint_of(value),
            TOTAL_PKTS => total_packets = uint_of(value),
            _ => {}
        }
    }
    let (Some(src), Some(dst)) = (src, dst) else { return Some(None) };
    Some(Some(FlowRecord {
        src,
        dst,
        src_port,
        dst_port,
        proto,
        bytes: bytes.or(out_bytes).or(total_bytes).unwrap_or(0),
        packets: packets.or(out_packets).or(total_packets).unwrap_or(0),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(exporter: &str, id: u16) -> TemplateKey {
        TemplateKey { exporter: exporter.parse().unwrap(), version: 9, domain: 0, id }
    }

    fn t() -> Template {
        Template::new(vec![Field { id: IPV4_SRC_ADDR, len: 4 }]).unwrap()
    }

    #[test]
    fn caps_per_exporter_and_overall() {
        let mut cache = TemplateCache::new(4, 2);
        cache.insert(key("10.0.0.1", 256), t());
        cache.insert(key("10.0.0.1", 257), t());
        assert!(cache.get(&key("10.0.0.1", 256)).is_some());
        cache.insert(key("10.0.0.1", 258), t());
        // 257 was the least recently used of that exporter
        assert!(cache.get(&key("10.0.0.1", 257)).is_none());
        assert_eq!(cache.len(), 2);
        for id in 300..310 {
            cache.insert(key("10.0.0.2", id), t());
        }
        assert!(cache.len() <= 4);
    }

    #[test]
    fn refuses_unusable_templates() {
        assert!(Template::new(vec![]).is_none());
        assert!(Template::new(vec![Field { id: 1, len: 0 }]).is_none());
        assert!(Template::new(vec![Field { id: 1, len: 1 }; MAX_FIELDS + 1]).is_none());
    }
}
