// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The subset of BER (X.690) SNMP uses: definite lengths only, INTEGER, OCTET STRING, NULL,
//! OBJECT IDENTIFIER, SEQUENCE and the SNMP application types. Everything a device sends is
//! attacker data: the reader is bounds-checked on every byte, never panics, refuses indefinite
//! lengths, oversized integers and OIDs longer than `MAX_OID_LEN`, and nests at most
//! `MAX_DEPTH` constructed values.

use std::fmt;

pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_IP_ADDRESS: u8 = 0x40;
pub const TAG_COUNTER32: u8 = 0x41;
pub const TAG_GAUGE32: u8 = 0x42;
pub const TAG_TIMETICKS: u8 = 0x43;
pub const TAG_OPAQUE: u8 = 0x44;
pub const TAG_COUNTER64: u8 = 0x46;
pub const TAG_NO_SUCH_OBJECT: u8 = 0x80;
pub const TAG_NO_SUCH_INSTANCE: u8 = 0x81;
pub const TAG_END_OF_MIB_VIEW: u8 = 0x82;

/// Sub-identifiers per OID (RFC 2578 allows 128).
pub const MAX_OID_LEN: usize = 128;
/// Constructed values inside each other (message > PDU > varbind list > varbind is 4).
pub const MAX_DEPTH: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError(pub &'static str);

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BER: {}", self.0)
    }
}

impl std::error::Error for DecodeError {}

pub type DecodeResult<T> = Result<T, DecodeError>;

/// An object identifier, kept as its numbers.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Oid(pub Vec<u32>);

impl Oid {
    /// "1.3.6.1.2.1.1.1.0" (a leading dot is accepted); None for anything else.
    pub fn parse(text: &str) -> Option<Oid> {
        let text = text.trim().trim_start_matches('.');
        let parts: Option<Vec<u32>> = text.split('.').map(|p| p.parse::<u32>().ok()).collect();
        let parts = parts?;
        (parts.len() >= 2 && parts.len() <= MAX_OID_LEN && parts[0] <= 2 && (parts[0] == 2 || parts[1] < 40)).then_some(Oid(parts))
    }

    pub fn starts_with(&self, prefix: &Oid) -> bool {
        self.0.starts_with(&prefix.0)
    }

    /// The numbers after `prefix` (the row index of a table column).
    pub fn suffix_after(&self, prefix: &Oid) -> Option<&[u32]> {
        self.starts_with(prefix).then(|| &self.0[prefix.0.len()..])
    }

    pub fn child(&self, more: &[u32]) -> Oid {
        let mut parts = self.0.clone();
        parts.extend_from_slice(more);
        Oid(parts)
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<String> = self.0.iter().map(u32::to_string).collect();
        f.write_str(&parts.join("."))
    }
}

/// A varbind value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Integer(i64),
    OctetString(Vec<u8>),
    Null,
    Oid(Oid),
    IpAddress([u8; 4]),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    Opaque(Vec<u8>),
    Counter64(u64),
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
}

impl Value {
    /// The number a metric can store; None for strings, OIDs and the exceptions.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Integer(v) => Some(*v as f64),
            Value::Counter32(v) | Value::Gauge32(v) | Value::TimeTicks(v) => Some(f64::from(*v)),
            Value::Counter64(v) => Some(*v as f64),
            _ => None,
        }
    }

    pub fn is_exception(&self) -> bool {
        matches!(self, Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMibView)
    }

    /// Text for display: bytes as lossy UTF-8 without control characters, at most `max` characters.
    pub fn display(&self, max: usize) -> String {
        let text = match self {
            Value::Integer(v) => v.to_string(),
            Value::OctetString(b) | Value::Opaque(b) => String::from_utf8_lossy(b).into_owned(),
            Value::Null => String::new(),
            Value::Oid(o) => o.to_string(),
            Value::IpAddress(a) => std::net::Ipv4Addr::from(*a).to_string(),
            Value::Counter32(v) | Value::Gauge32(v) | Value::TimeTicks(v) => v.to_string(),
            Value::Counter64(v) => v.to_string(),
            Value::NoSuchObject => "noSuchObject".into(),
            Value::NoSuchInstance => "noSuchInstance".into(),
            Value::EndOfMibView => "endOfMibView".into(),
        };
        text.chars().filter(|c| !c.is_control()).take(max).collect()
    }
}

// --- encoding ---------------------------------------------------------------------------------

pub fn encode_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = (len as u64).to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (8 - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

pub fn encode_tlv(out: &mut Vec<u8>, tag: u8, content: &[u8]) {
    out.push(tag);
    encode_len(out, content.len());
    out.extend_from_slice(content);
}

/// Two's complement, shortest form.
pub fn encode_integer(out: &mut Vec<u8>, value: i64) {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let (b, next) = (bytes[start], bytes[start + 1]);
        if (b == 0x00 && next & 0x80 == 0) || (b == 0xFF && next & 0x80 != 0) {
            start += 1;
        } else {
            break;
        }
    }
    encode_tlv(out, TAG_INTEGER, &bytes[start..]);
}

/// Unsigned application integers (Counter32, Gauge32, TimeTicks, Counter64).
pub fn encode_unsigned(out: &mut Vec<u8>, tag: u8, value: u64) {
    let bytes = value.to_be_bytes();
    let skip = bytes.iter().take(7).take_while(|b| **b == 0).count();
    let mut content = Vec::with_capacity(9);
    if bytes[skip] & 0x80 != 0 {
        content.push(0);
    }
    content.extend_from_slice(&bytes[skip..]);
    encode_tlv(out, tag, &content);
}

pub fn encode_oid(out: &mut Vec<u8>, oid: &Oid) {
    let parts = &oid.0;
    let mut content = Vec::with_capacity(parts.len() + 4);
    let (first, second) = (parts.first().copied().unwrap_or(0), parts.get(1).copied().unwrap_or(0));
    push_base128(&mut content, first * 40 + second);
    for part in parts.iter().skip(2) {
        push_base128(&mut content, *part);
    }
    encode_tlv(out, TAG_OID, &content);
}

fn push_base128(out: &mut Vec<u8>, value: u32) {
    let mut groups = [0u8; 5];
    let mut n = 0;
    let mut v = value;
    loop {
        groups[n] = (v & 0x7F) as u8;
        n += 1;
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    for i in (0..n).rev() {
        out.push(groups[i] | if i > 0 { 0x80 } else { 0 });
    }
}

pub fn encode_value(out: &mut Vec<u8>, value: &Value) {
    match value {
        Value::Integer(v) => encode_integer(out, *v),
        Value::OctetString(b) => encode_tlv(out, TAG_OCTET_STRING, b),
        Value::Null => encode_tlv(out, TAG_NULL, &[]),
        Value::Oid(o) => encode_oid(out, o),
        Value::IpAddress(a) => encode_tlv(out, TAG_IP_ADDRESS, a),
        Value::Counter32(v) => encode_unsigned(out, TAG_COUNTER32, u64::from(*v)),
        Value::Gauge32(v) => encode_unsigned(out, TAG_GAUGE32, u64::from(*v)),
        Value::TimeTicks(v) => encode_unsigned(out, TAG_TIMETICKS, u64::from(*v)),
        Value::Opaque(b) => encode_tlv(out, TAG_OPAQUE, b),
        Value::Counter64(v) => encode_unsigned(out, TAG_COUNTER64, *v),
        Value::NoSuchObject => encode_tlv(out, TAG_NO_SUCH_OBJECT, &[]),
        Value::NoSuchInstance => encode_tlv(out, TAG_NO_SUCH_INSTANCE, &[]),
        Value::EndOfMibView => encode_tlv(out, TAG_END_OF_MIB_VIEW, &[]),
    }
}

// --- decoding ---------------------------------------------------------------------------------

/// A cursor over `buf[pos..end]`. Positions are absolute in the whole message, so the USM code
/// can find the authentication parameters inside it.
#[derive(Clone, Copy)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    end: usize,
    depth: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0, end: buf.len(), depth: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.end
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    fn byte(&mut self) -> DecodeResult<u8> {
        if self.pos >= self.end {
            return Err(DecodeError("truncated"));
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn length(&mut self) -> DecodeResult<usize> {
        let first = self.byte()?;
        if first & 0x80 == 0 {
            return Ok(usize::from(first));
        }
        let count = usize::from(first & 0x7F);
        if count == 0 {
            return Err(DecodeError("indefinite length"));
        }
        if count > 4 {
            return Err(DecodeError("length too large"));
        }
        let mut len = 0usize;
        for _ in 0..count {
            len = (len << 8) | usize::from(self.byte()?);
        }
        Ok(len)
    }

    /// The next TLV: its tag, the absolute offset of its content and the content.
    pub fn tlv(&mut self) -> DecodeResult<(u8, usize, &'a [u8])> {
        let tag = self.byte()?;
        if tag & 0x1F == 0x1F {
            return Err(DecodeError("multi-byte tags are not used by SNMP"));
        }
        let len = self.length()?;
        let start = self.pos;
        let stop = start.checked_add(len).ok_or(DecodeError("length overflow"))?;
        if stop > self.end {
            return Err(DecodeError("value runs past its container"));
        }
        self.pos = stop;
        Ok((tag, start, &self.buf[start..stop]))
    }

    /// The next value must have `tag`.
    pub fn expect(&mut self, tag: u8) -> DecodeResult<(usize, &'a [u8])> {
        let (got, start, content) = self.tlv()?;
        if got != tag {
            return Err(DecodeError("unexpected tag"));
        }
        Ok((start, content))
    }

    /// A reader over the content of the next constructed value with `tag`.
    pub fn enter(&mut self, tag: u8) -> DecodeResult<Reader<'a>> {
        let (start, content) = self.expect(tag)?;
        self.inner(start, content.len())
    }

    /// A reader over the next constructed value whatever its tag (PDUs); returns the tag too.
    pub fn enter_any(&mut self) -> DecodeResult<(u8, Reader<'a>)> {
        let (tag, start, content) = self.tlv()?;
        if tag & 0x20 == 0 {
            return Err(DecodeError("expected a constructed value"));
        }
        Ok((tag, self.inner(start, content.len())?))
    }

    fn inner(&self, start: usize, len: usize) -> DecodeResult<Reader<'a>> {
        if self.depth + 1 > MAX_DEPTH {
            return Err(DecodeError("nested too deeply"));
        }
        Ok(Reader { buf: self.buf, pos: start, end: start + len, depth: self.depth + 1 })
    }

    pub fn integer(&mut self) -> DecodeResult<i64> {
        let (_, content) = self.expect(TAG_INTEGER)?;
        decode_signed(content)
    }

    pub fn octets(&mut self) -> DecodeResult<&'a [u8]> {
        self.expect(TAG_OCTET_STRING).map(|(_, c)| c)
    }

    pub fn oid(&mut self) -> DecodeResult<Oid> {
        let (_, content) = self.expect(TAG_OID)?;
        decode_oid(content)
    }

    pub fn value(&mut self) -> DecodeResult<Value> {
        let (tag, _, c) = self.tlv()?;
        Ok(match tag {
            TAG_INTEGER => Value::Integer(decode_signed(c)?),
            TAG_OCTET_STRING => Value::OctetString(c.to_vec()),
            TAG_NULL => Value::Null,
            TAG_OID => Value::Oid(decode_oid(c)?),
            TAG_IP_ADDRESS => Value::IpAddress(c.try_into().map_err(|_| DecodeError("IpAddress is not 4 bytes"))?),
            TAG_COUNTER32 => Value::Counter32(u32::try_from(decode_unsigned(c, 5)?).map_err(|_| DecodeError("Counter32 too large"))?),
            TAG_GAUGE32 => Value::Gauge32(u32::try_from(decode_unsigned(c, 5)?).map_err(|_| DecodeError("Gauge32 too large"))?),
            TAG_TIMETICKS => Value::TimeTicks(u32::try_from(decode_unsigned(c, 5)?).map_err(|_| DecodeError("TimeTicks too large"))?),
            TAG_OPAQUE => Value::Opaque(c.to_vec()),
            TAG_COUNTER64 => Value::Counter64(decode_unsigned(c, 9)?),
            TAG_NO_SUCH_OBJECT => Value::NoSuchObject,
            TAG_NO_SUCH_INSTANCE => Value::NoSuchInstance,
            TAG_END_OF_MIB_VIEW => Value::EndOfMibView,
            _ => return Err(DecodeError("unknown value type")),
        })
    }
}

pub fn decode_signed(content: &[u8]) -> DecodeResult<i64> {
    if content.is_empty() || content.len() > 8 {
        return Err(DecodeError("bad INTEGER length"));
    }
    let mut value: i64 = if content[0] & 0x80 != 0 { -1 } else { 0 };
    for b in content {
        value = (value << 8) | i64::from(*b);
    }
    Ok(value)
}

fn decode_unsigned(content: &[u8], max_len: usize) -> DecodeResult<u64> {
    if content.is_empty() || content.len() > max_len {
        return Err(DecodeError("bad unsigned length"));
    }
    if content.len() == 9 && content[0] != 0 {
        return Err(DecodeError("unsigned too large"));
    }
    Ok(content.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
}

pub fn decode_oid(content: &[u8]) -> DecodeResult<Oid> {
    if content.is_empty() {
        return Err(DecodeError("empty OID"));
    }
    let mut parts = Vec::with_capacity(content.len() + 1);
    let mut value: u64 = 0;
    let mut started = false;
    for (i, b) in content.iter().enumerate() {
        if !started && *b == 0x80 {
            return Err(DecodeError("OID sub-identifier with a leading zero group"));
        }
        started = true;
        value = (value << 7) | u64::from(b & 0x7F);
        if value > u64::from(u32::MAX) {
            return Err(DecodeError("OID sub-identifier too large"));
        }
        if b & 0x80 == 0 {
            if i == 0 || parts.is_empty() {
                // the first sub-identifier carries the first two arcs
                let v = value as u32;
                let (first, second) = if v < 40 { (0, v) } else if v < 80 { (1, v - 40) } else { (2, v - 80) };
                parts.push(first);
                parts.push(second);
            } else {
                parts.push(value as u32);
            }
            if parts.len() > MAX_OID_LEN {
                return Err(DecodeError("OID too long"));
            }
            value = 0;
            started = false;
        }
    }
    if started {
        return Err(DecodeError("OID ends inside a sub-identifier"));
    }
    Ok(Oid(parts))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(value: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        encode_value(&mut out, value);
        out
    }

    #[test]
    fn integers_use_the_shortest_twos_complement() {
        assert_eq!(enc(&Value::Integer(0)), [0x02, 0x01, 0x00]);
        assert_eq!(enc(&Value::Integer(127)), [0x02, 0x01, 0x7F]);
        assert_eq!(enc(&Value::Integer(128)), [0x02, 0x02, 0x00, 0x80]);
        assert_eq!(enc(&Value::Integer(-1)), [0x02, 0x01, 0xFF]);
        assert_eq!(enc(&Value::Integer(-129)), [0x02, 0x02, 0xFF, 0x7F]);
        assert_eq!(enc(&Value::Integer(0x1234_5678)), [0x02, 0x04, 0x12, 0x34, 0x56, 0x78]);
        for v in [0, 1, -1, 255, -256, i64::from(i32::MAX), i64::from(i32::MIN), i64::MAX, i64::MIN] {
            assert_eq!(Reader::new(&enc(&Value::Integer(v))).value().unwrap(), Value::Integer(v), "{v}");
        }
    }

    #[test]
    fn unsigned_types_get_a_leading_zero_when_the_top_bit_is_set() {
        assert_eq!(enc(&Value::Counter32(0xFFFF_FFFF)), [0x41, 0x05, 0x00, 0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(enc(&Value::Gauge32(100)), [0x42, 0x01, 0x64]);
        assert_eq!(enc(&Value::TimeTicks(0)), [0x43, 0x01, 0x00]);
        assert_eq!(enc(&Value::Counter64(u64::MAX)), [0x46, 0x09, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        for v in [Value::Counter32(u32::MAX), Value::Counter64(u64::MAX), Value::Counter64(0), Value::TimeTicks(123_456)] {
            assert_eq!(Reader::new(&enc(&v)).value().unwrap(), v);
        }
    }

    #[test]
    fn oids_encode_like_the_rfc_examples() {
        let sys_descr = Oid::parse("1.3.6.1.2.1.1.1.0").unwrap();
        assert_eq!(enc(&Value::Oid(sys_descr.clone())), [0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00]);
        // multi-byte sub-identifiers: 311 = 0x82 0x37, 4294967295 = 0x8F 0xFF 0xFF 0xFF 0x7F
        let big = Oid::parse("1.3.6.1.4.1.311.4294967295").unwrap();
        let bytes = enc(&Value::Oid(big.clone()));
        assert_eq!(bytes, [0x06, 0x0C, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x8F, 0xFF, 0xFF, 0xFF, 0x7F]);
        assert_eq!(Reader::new(&bytes).value().unwrap(), Value::Oid(big));
        assert_eq!(sys_descr.to_string(), "1.3.6.1.2.1.1.1.0");
        assert_eq!(Oid::parse(".1.3.6"), Some(Oid(vec![1, 3, 6])));
        for bad in ["", "1", "a.b", "3.1", "1.40", "1.3.-1"] {
            assert!(Oid::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn long_lengths_round_trip() {
        let content = vec![0x41u8; 300];
        let bytes = enc(&Value::OctetString(content.clone()));
        assert_eq!(&bytes[..4], &[0x04, 0x82, 0x01, 0x2C]);
        assert_eq!(Reader::new(&bytes).value().unwrap(), Value::OctetString(content));
    }

    #[test]
    fn exceptions_and_ip_addresses_decode() {
        assert_eq!(Reader::new(&[0x80, 0x00]).value().unwrap(), Value::NoSuchObject);
        assert_eq!(Reader::new(&[0x81, 0x00]).value().unwrap(), Value::NoSuchInstance);
        assert_eq!(Reader::new(&[0x82, 0x00]).value().unwrap(), Value::EndOfMibView);
        assert_eq!(Reader::new(&[0x40, 0x04, 192, 168, 1, 1]).value().unwrap(), Value::IpAddress([192, 168, 1, 1]));
    }

    #[test]
    fn malformed_input_is_refused_not_panicking() {
        let bad: &[&[u8]] = &[
            &[],
            &[0x02],
            &[0x02, 0x00],
            &[0x02, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9],
            &[0x04, 0x80],                   // indefinite length
            &[0x04, 0x85, 1, 1, 1, 1, 1],    // 5-byte length
            &[0x04, 0x05, 0x41],             // runs past the buffer
            &[0x06, 0x02, 0x2B, 0x86],       // OID ends inside a sub-identifier
            &[0x06, 0x06, 0x2B, 0x90, 0x80, 0x80, 0x80, 0x00], // sub-identifier > u32
            &[0x40, 0x03, 1, 2, 3],          // short IpAddress
            &[0x41, 0x06, 1, 0, 0, 0, 0, 0], // Counter32 too long
            &[0x1F, 0x01, 0x00],             // multi-byte tag
            &[0x47, 0x00],                   // unknown type
        ];
        for bytes in bad {
            assert!(Reader::new(bytes).value().is_err(), "{bytes:?}");
        }
    }

    #[test]
    fn deep_nesting_is_refused() {
        let mut bytes = vec![0x05, 0x00];
        for _ in 0..(MAX_DEPTH + 2) {
            let mut outer = Vec::new();
            encode_tlv(&mut outer, TAG_SEQUENCE, &bytes);
            bytes = outer;
        }
        let mut reader = Reader::new(&bytes);
        let mut result = Ok(());
        for _ in 0..(MAX_DEPTH + 2) {
            match reader.enter(TAG_SEQUENCE) {
                Ok(inner) => reader = inner,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        assert!(result.is_err());
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut seed: u64 = 0x5EED_1234;
        for _ in 0..20_000 {
            let len = (seed % 40) as usize;
            let mut bytes = Vec::with_capacity(len);
            for _ in 0..len {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                bytes.push((seed >> 33) as u8);
            }
            let mut reader = Reader::new(&bytes);
            while !reader.is_empty() && reader.value().is_ok() {}
        }
    }
}
