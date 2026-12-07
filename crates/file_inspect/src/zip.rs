// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! A minimal read-only zip reader (central directory, stored and DEFLATE entries) whose every
//! read goes through the inspection budget.

use crate::budget::{Codec, Ctx};
use crate::text::{u16le, u32le};
use crate::Kind;

pub struct Entry<'a> {
    pub name: String,
    method: u16,
    data: &'a [u8],
    declared_size: u64,
}

/// End of central directory: last `PK\5\6` within the final 64 KiB + 22 bytes.
fn eocd(data: &[u8]) -> Option<usize> {
    let from = data.len().saturating_sub(65_557);
    (from..data.len().saturating_sub(21)).rev().find(|&i| data[i..].starts_with(b"PK\x05\x06"))
}

fn local_data(data: &[u8], offset: usize, compressed: usize) -> Option<&[u8]> {
    if !data.get(offset..)?.starts_with(b"PK\x03\x04") {
        return None;
    }
    let start = offset + 30 + u16le(data, offset + 26)? as usize + u16le(data, offset + 28)? as usize;
    let end = start.checked_add(compressed)?.min(data.len());
    data.get(start..end)
}

/// The entries of the archive (central directory; local headers when it is missing).
pub fn entries<'a>(ctx: &mut Ctx, data: &'a [u8]) -> Vec<Entry<'a>> {
    let mut out = Vec::new();
    if let Some(end) = eocd(data) {
        let count = u16le(data, end + 10).unwrap_or(0) as usize;
        let mut pos = u32le(data, end + 16).unwrap_or(u32::MAX) as usize;
        for _ in 0..count {
            if !ctx.tick() || !data.get(pos..).is_some_and(|d| d.starts_with(b"PK\x01\x02")) {
                break;
            }
            let (Some(method), Some(compressed), Some(size), Some(name_len), Some(extra), Some(comment), Some(local)) = (
                u16le(data, pos + 10),
                u32le(data, pos + 20),
                u32le(data, pos + 24),
                u16le(data, pos + 28),
                u16le(data, pos + 30),
                u16le(data, pos + 32),
                u32le(data, pos + 42),
            ) else {
                break;
            };
            let Some(name) = data.get(pos + 46..pos + 46 + name_len as usize) else { break };
            if let Some(body) = local_data(data, local as usize, compressed as usize) {
                out.push(Entry { name: String::from_utf8_lossy(name).into_owned(), method, data: body, declared_size: size as u64 });
            }
            pos += 46 + name_len as usize + extra as usize + comment as usize;
        }
    }
    if out.is_empty() {
        let mut pos = 0;
        while data.get(pos..).is_some_and(|d| d.starts_with(b"PK\x03\x04")) && ctx.tick() {
            let (Some(method), Some(compressed), Some(size), Some(name_len)) =
                (u16le(data, pos + 8), u32le(data, pos + 18), u32le(data, pos + 22), u16le(data, pos + 26))
            else {
                break;
            };
            let Some(name) = data.get(pos + 30..pos + 30 + name_len as usize) else { break };
            let Some(body) = local_data(data, pos, compressed as usize) else { break };
            let next = body.as_ptr() as usize - data.as_ptr() as usize + body.len();
            out.push(Entry { name: String::from_utf8_lossy(name).into_owned(), method, data: body, declared_size: size as u64 });
            if compressed == 0 || next <= pos {
                break;
            }
            pos = next;
        }
    }
    out
}

/// An entry's content, decompressed under the budget (`None` for other methods).
pub fn read(ctx: &mut Ctx, entry: &Entry) -> Option<Vec<u8>> {
    if !entry.data.is_empty() && entry.declared_size / entry.data.len() as u64 > ctx.limits.max_ratio && entry.declared_size > 1024 * 1024 {
        ctx.add(Kind::DecompressionBomb, Some(format!("{}: {} bytes declared from {}", entry.name, entry.declared_size, entry.data.len())));
    }
    match entry.method {
        0 => ctx.charge(entry.data.len()).then(|| entry.data.to_vec()),
        8 => ctx.inflate(entry.data, Codec::Raw),
        _ => None,
    }
}

#[cfg(test)]
pub mod build {
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::Write;

    /// A zip with DEFLATE entries and a central directory.
    pub fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, content) in files {
            let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
            e.write_all(content).unwrap();
            let body = e.finish().unwrap();
            let offset = out.len() as u32;
            let mut local = b"PK\x03\x04".to_vec();
            local.extend([20, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            local.extend((body.len() as u32).to_le_bytes());
            local.extend((content.len() as u32).to_le_bytes());
            local.extend((name.len() as u16).to_le_bytes());
            local.extend(0u16.to_le_bytes());
            local.extend(name.as_bytes());
            out.extend(local);
            out.extend(&body);
            let mut c = b"PK\x01\x02".to_vec();
            c.extend([20, 0, 20, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            c.extend((body.len() as u32).to_le_bytes());
            c.extend((content.len() as u32).to_le_bytes());
            c.extend((name.len() as u16).to_le_bytes());
            c.extend([0u8; 12]);
            c.extend(offset.to_le_bytes());
            c.extend(name.as_bytes());
            central.extend(c);
        }
        let cd_offset = out.len() as u32;
        out.extend(&central);
        out.extend(b"PK\x05\x06");
        out.extend([0u8; 4]);
        out.extend((files.len() as u16).to_le_bytes());
        out.extend((files.len() as u16).to_le_bytes());
        out.extend((central.len() as u32).to_le_bytes());
        out.extend(cd_offset.to_le_bytes());
        out.extend([0u8; 2]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::build::zip;
    use super::*;
    use crate::Limits;

    #[test]
    fn reads_entries_both_ways() {
        let archive = zip(&[("a.txt", b"hello"), ("b/c.xml", b"<x/>")]);
        let limits = Limits::standard();
        let mut ctx = Ctx::new(&limits);
        let list = entries(&mut ctx, &archive);
        assert_eq!(list.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["a.txt", "b/c.xml"]);
        assert_eq!(read(&mut ctx, &list[0]).unwrap(), b"hello");
        // without the central directory, the local headers are walked
        let cd = find_cd(&archive);
        let list = entries(&mut ctx, &archive[..cd]);
        assert_eq!(list.len(), 2);
        assert_eq!(read(&mut ctx, &list[1]).unwrap(), b"<x/>");
    }

    fn find_cd(a: &[u8]) -> usize {
        a.windows(4).position(|w| w == b"PK\x01\x02").unwrap()
    }
}
