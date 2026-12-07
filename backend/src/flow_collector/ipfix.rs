// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! IPFIX (RFC 7011): template sets (2), options template sets (3) and data sets (>= 256),
//! with enterprise-specific fields (read past, never interpreted) and variable-length fields.

use super::netflow_v9::Decoded;
use super::reader::{DecodeError, Reader};
use super::templates::{decode_records, Field, Template, TemplateCache, TemplateKey};
use std::net::IpAddr;

pub const VERSION: u16 = 10;
const HEADER_LEN: usize = 16;
const SET_HEADER: usize = 4;
const TEMPLATE_SET: u16 = 2;
const OPTIONS_SET: u16 = 3;
const FIRST_DATA_SET: u16 = 256;
const ENTERPRISE_BIT: u16 = 0x8000;

pub fn decode(exporter: IpAddr, buf: &[u8], cache: &mut TemplateCache) -> Result<Decoded, DecodeError> {
    let mut r = Reader::new(buf);
    if r.u16().ok_or(DecodeError::Truncated)? != VERSION {
        return Err(DecodeError::BadVersion);
    }
    let total = usize::from(r.u16().ok_or(DecodeError::Truncated)?);
    if total < HEADER_LEN || total > buf.len() {
        return Err(DecodeError::BadLength);
    }
    // the message may be followed by padding: only its own length is read
    let mut r = Reader::new(buf.get(..total).ok_or(DecodeError::BadLength)?);
    r.skip(2 + 2 + 4 + 4).ok_or(DecodeError::Truncated)?; // version, length, export time, sequence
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
            TEMPLATE_SET => read_templates(&mut set, cache, key, false),
            OPTIONS_SET => read_templates(&mut set, cache, key, true),
            id if id >= FIRST_DATA_SET => match cache.get(&key(id)) {
                Some(template) => {
                    let template = template.clone();
                    decode_records(&mut set, &template, true, &mut out.flows);
                }
                None => out.missing_templates += 1,
            },
            _ => {}
        }
    }
    Ok(out)
}

fn read_templates(set: &mut Reader, cache: &mut TemplateCache, key: impl Fn(u16) -> TemplateKey, options: bool) {
    while set.remaining() >= 4 {
        let (Some(id), Some(count)) = (set.u16(), set.u16()) else { return };
        if options && set.u16().is_none() {
            return; // scope field count
        }
        if count == 0 {
            // template withdrawal
            cache.remove(&key(id));
            continue;
        }
        if usize::from(count) * 4 > set.remaining() {
            return;
        }
        let mut fields = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let (Some(raw_id), Some(len)) = (set.u16(), set.u16()) else { return };
            let id = if raw_id & ENTERPRISE_BIT != 0 {
                if set.u32().is_none() {
                    return;
                }
                0
            } else {
                raw_id
            };
            fields.push(Field { id, len });
        }
        if id >= FIRST_DATA_SET {
            if let Some(template) = Template::new(fields) {
                cache.insert(key(id), template);
            }
        }
    }
}

/// An IPFIX message for the tests: template 300 (src, dst, enterprise field, variable field,
/// dport, proto, octetDeltaCount 8 bytes) and the given flows (src, dst, dport, proto, bytes).
#[cfg(test)]
pub fn build(flows: &[([u8; 4], [u8; 4], u16, u8, u64)]) -> Vec<u8> {
    let mut sets = Vec::new();
    let mut template = Vec::new();
    template.extend_from_slice(&300u16.to_be_bytes());
    template.extend_from_slice(&7u16.to_be_bytes());
    for (id, len) in [(8u16, 4u16), (12, 4)] {
        template.extend_from_slice(&id.to_be_bytes());
        template.extend_from_slice(&len.to_be_bytes());
    }
    template.extend_from_slice(&(0x8000u16 | 42).to_be_bytes());
    template.extend_from_slice(&2u16.to_be_bytes());
    template.extend_from_slice(&9u32.to_be_bytes());
    for (id, len) in [(82u16, 0xffffu16), (11, 2), (4, 1), (1, 8)] {
        template.extend_from_slice(&id.to_be_bytes());
        template.extend_from_slice(&len.to_be_bytes());
    }
    sets.extend_from_slice(&2u16.to_be_bytes());
    sets.extend_from_slice(&((4 + template.len()) as u16).to_be_bytes());
    sets.extend_from_slice(&template);
    let mut data = Vec::new();
    for (src, dst, dp, proto, bytes) in flows {
        data.extend_from_slice(src);
        data.extend_from_slice(dst);
        data.extend_from_slice(&[0xaa, 0xbb]);
        data.extend_from_slice(&[3, b'e', b't', b'h']);
        data.extend_from_slice(&dp.to_be_bytes());
        data.push(*proto);
        data.extend_from_slice(&bytes.to_be_bytes());
    }
    sets.extend_from_slice(&300u16.to_be_bytes());
    sets.extend_from_slice(&((4 + data.len()) as u16).to_be_bytes());
    sets.extend_from_slice(&data);
    let mut out = Vec::new();
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&((HEADER_LEN + sets.len()) as u16).to_be_bytes());
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&sets);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_enterprise_and_variable_fields() {
        let mut cache = TemplateCache::new(16, 8);
        let exporter: IpAddr = "192.0.2.9".parse().unwrap();
        let decoded = decode(exporter, &build(&[([10, 1, 1, 1], [10, 1, 1, 2], 44818, 6, 1 << 33)]), &mut cache).unwrap();
        assert_eq!(decoded.flows.len(), 1);
        let flow = decoded.flows[0];
        assert_eq!((flow.dst_port, flow.proto, flow.bytes), (44818, 6, 1 << 33));
        assert_eq!(flow.dst, "10.1.1.2".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn withdrawal_removes_the_template() {
        let mut cache = TemplateCache::new(16, 8);
        let exporter: IpAddr = "192.0.2.9".parse().unwrap();
        decode(exporter, &build(&[]), &mut cache).unwrap();
        assert_eq!(cache.len(), 1);
        let mut msg = Vec::new();
        msg.extend_from_slice(&VERSION.to_be_bytes());
        msg.extend_from_slice(&((HEADER_LEN + 8) as u16).to_be_bytes());
        msg.extend_from_slice(&[0; 8]);
        msg.extend_from_slice(&1u32.to_be_bytes());
        msg.extend_from_slice(&[0, 2, 0, 8, 1, 44, 0, 0]);
        decode(exporter, &msg, &mut cache).unwrap();
        assert!(cache.is_empty());
    }

    #[test]
    fn refuses_a_length_beyond_the_datagram() {
        let mut cache = TemplateCache::new(16, 8);
        let mut buf = build(&[]);
        buf[3] = buf[3].wrapping_add(1);
        buf[2] = 0xff;
        assert_eq!(decode("192.0.2.9".parse().unwrap(), &buf, &mut cache), Err(DecodeError::BadLength));
    }
}
