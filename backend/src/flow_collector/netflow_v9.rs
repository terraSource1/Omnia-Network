// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! NetFlow v9 (RFC 3954): template flowsets (id 0), options templates (id 1) and data
//! flowsets (id >= 256) decoded against the templates of that exporter and source id.

use super::reader::{DecodeError, FlowRecord, Reader};
use super::templates::{decode_records, Field, Template, TemplateCache, TemplateKey};
use std::net::IpAddr;

pub const VERSION: u16 = 9;
const SET_HEADER: usize = 4;
const TEMPLATE_SET: u16 = 0;
const OPTIONS_SET: u16 = 1;
const FIRST_DATA_SET: u16 = 256;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Decoded {
    pub flows: Vec<FlowRecord>,
    /// Data sets whose template is not known (yet): counted, skipped.
    pub missing_templates: u32,
}

pub fn decode(exporter: IpAddr, buf: &[u8], cache: &mut TemplateCache) -> Result<Decoded, DecodeError> {
    let mut r = Reader::new(buf);
    if r.u16().ok_or(DecodeError::Truncated)? != VERSION {
        return Err(DecodeError::BadVersion);
    }
    r.skip(2 + 4 + 4 + 4).ok_or(DecodeError::Truncated)?; // count, uptime, unix secs, sequence
    let domain = r.u32().ok_or(DecodeError::Truncated)?;
    let mut out = Decoded::default();
    while r.remaining() >= SET_HEADER {
        let id = r.u16().ok_or(DecodeError::Truncated)?;
        let len = usize::from(r.u16().ok_or(DecodeError::Truncated)?);
        if len < SET_HEADER {
            return Err(DecodeError::BadLength);
        }
        let mut set = r.sub(len - SET_HEADER).ok_or(DecodeError::Truncated)?;
        let key = |id| TemplateKey { exporter, version: VERSION, domain, id };
        match id {
            TEMPLATE_SET => read_templates(&mut set, cache, key),
            OPTIONS_SET => read_options_templates(&mut set, cache, key),
            id if id >= FIRST_DATA_SET => match cache.get(&key(id)) {
                Some(template) => {
                    let template = template.clone();
                    decode_records(&mut set, &template, false, &mut out.flows);
                }
                None => out.missing_templates += 1,
            },
            _ => {}
        }
    }
    Ok(out)
}

fn read_fields(set: &mut Reader, count: usize) -> Option<Vec<Field>> {
    // a count beyond the set's bytes ends here instead of reserving memory for it
    if count.checked_mul(4)? > set.remaining() {
        return None;
    }
    (0..count).map(|_| Some(Field { id: set.u16()?, len: set.u16()? })).collect()
}

fn read_templates(set: &mut Reader, cache: &mut TemplateCache, key: impl Fn(u16) -> TemplateKey) {
    while set.remaining() >= 4 {
        let (Some(id), Some(count)) = (set.u16(), set.u16()) else { return };
        let Some(fields) = read_fields(set, usize::from(count)) else { return };
        if id < FIRST_DATA_SET {
            continue;
        }
        if let Some(template) = Template::new(fields) {
            cache.insert(key(id), template);
        }
    }
}

fn read_options_templates(set: &mut Reader, cache: &mut TemplateCache, key: impl Fn(u16) -> TemplateKey) {
    while set.remaining() >= 6 {
        let (Some(id), Some(scope_len), Some(option_len)) = (set.u16(), set.u16(), set.u16()) else { return };
        let count = (usize::from(scope_len) + usize::from(option_len)) / 4;
        let Some(fields) = read_fields(set, count) else { return };
        // options data carries no addresses: storing the template lets its records be skipped
        if id >= FIRST_DATA_SET {
            if let Some(template) = Template::new(fields) {
                cache.insert(key(id), template);
            }
        }
    }
}

/// A v9 datagram for the tests: one template (id 256: src, dst, sport, dport, proto, bytes,
/// packets) and one data flowset with the given flows, optionally without the template.
#[cfg(test)]
pub fn build(flows: &[([u8; 4], [u8; 4], u16, u16, u8, u32, u32)], with_template: bool) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&[0; 12]);
    out.extend_from_slice(&7u32.to_be_bytes());
    if with_template {
        let fields: [(u16, u16); 7] = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (1, 4), (2, 4)];
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&((4 + 4 + fields.len() * 4) as u16).to_be_bytes());
        out.extend_from_slice(&256u16.to_be_bytes());
        out.extend_from_slice(&(fields.len() as u16).to_be_bytes());
        for (id, len) in fields {
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(&len.to_be_bytes());
        }
    }
    let mut data = Vec::new();
    for (src, dst, sp, dp, proto, bytes, pkts) in flows {
        data.extend_from_slice(src);
        data.extend_from_slice(dst);
        data.extend_from_slice(&sp.to_be_bytes());
        data.extend_from_slice(&dp.to_be_bytes());
        data.push(*proto);
        data.extend_from_slice(&bytes.to_be_bytes());
        data.extend_from_slice(&pkts.to_be_bytes());
    }
    // padding to 4 bytes, as exporters send it
    while data.len() % 4 != 0 {
        data.push(0);
    }
    out.extend_from_slice(&256u16.to_be_bytes());
    out.extend_from_slice(&((4 + data.len()) as u16).to_be_bytes());
    out.extend_from_slice(&data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exporter() -> IpAddr {
        "192.0.2.1".parse().unwrap()
    }

    #[test]
    fn decodes_with_the_template_of_the_same_exporter() {
        let mut cache = TemplateCache::new(16, 8);
        let flow = ([10, 0, 0, 1], [10, 0, 0, 2], 40000, 4840, 6, 900, 9);
        let decoded = decode(exporter(), &build(&[flow, flow], true), &mut cache).unwrap();
        assert_eq!(decoded.flows.len(), 2);
        assert_eq!((decoded.flows[0].dst_port, decoded.flows[0].bytes, decoded.flows[0].packets), (4840, 900, 9));
        // later datagrams may carry data only
        assert_eq!(decode(exporter(), &build(&[flow], false), &mut cache).unwrap().flows.len(), 1);
        // another exporter's data is not decoded with this template
        let other = decode("192.0.2.2".parse().unwrap(), &build(&[flow], false), &mut cache).unwrap();
        assert_eq!((other.flows.len(), other.missing_templates), (0, 1));
    }

    #[test]
    fn refuses_bad_sets() {
        let mut cache = TemplateCache::new(16, 8);
        let mut buf = build(&[([1, 1, 1, 1], [2, 2, 2, 2], 1, 2, 6, 1, 1)], true);
        assert_eq!(decode(exporter(), &buf[..buf.len() - 2], &mut cache), Err(DecodeError::Truncated));
        buf[22] = 0;
        buf[23] = 2; // template set length 2 < header
        assert_eq!(decode(exporter(), &buf, &mut cache), Err(DecodeError::BadLength));
    }
}
