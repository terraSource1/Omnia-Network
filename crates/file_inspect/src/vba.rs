// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! VBA projects inside a CFB file: presence of macros, auto-exec procedure names and calls that
//! start programs or download files, read from the module source ([MS-OVBA] compression).

use crate::budget::Ctx;
use crate::cfb::{Cfb, STORAGE, STREAM};
use crate::text::{self, u16le, u32le};
use crate::{script, Kind};

/// Decompressed source kept per module.
const MAX_MODULE_SOURCE: usize = 1024 * 1024;
const MAX_DIR_RECORDS: usize = 10_000;
/// Offsets tried per stream when the `dir` stream cannot be read.
const MAX_GUESSES: usize = 32;

const AUTOEXEC: [&[u8]; 16] = [
    b"autoopen", b"auto_open", b"autoexec", b"autonew", b"autoclose", b"auto_close", b"document_open", b"document_close",
    b"document_new", b"documentopen", b"documentbeforeclose", b"workbook_open", b"workbook_activate", b"workbook_beforeclose",
    b"app_documentopen", b"presentation_open",
];

const SHELL_CALLS: [&[u8]; 9] = [
    b"wscript.shell", b"shell.application", b"urldownloadtofile", b"msxml2.xmlhttp", b"winhttp.winhttprequest", b"adodb.stream",
    b"powershell", b"createprocess", b"shellexecute",
];

/// [MS-OVBA] 2.4.1 decompression of a compressed container, at most `cap` bytes out. Corrupt
/// input returns what was decoded before the error (`None` when nothing was).
pub fn decompress(src: &[u8], cap: usize) -> Option<Vec<u8>> {
    if src.first() != Some(&1) {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 1;
    'chunks: while pos + 2 <= src.len() && out.len() < cap {
        let header = u16le(src, pos)?;
        if (header >> 12) & 0b111 != 0b011 {
            break;
        }
        let chunk_end = (pos + 3 + (header & 0x0FFF) as usize).min(src.len());
        pos += 2;
        let chunk_start = out.len();
        if header & 0x8000 == 0 {
            let end = (pos + 4096).min(src.len());
            out.extend_from_slice(&src[pos..end]);
            pos = end;
            continue;
        }
        while pos < chunk_end {
            let flags = src[pos];
            pos += 1;
            for bit in 0..8 {
                if pos >= chunk_end || out.len() >= cap {
                    break;
                }
                if flags >> bit & 1 == 0 {
                    out.push(src[pos]);
                    pos += 1;
                    continue;
                }
                let Some(token) = u16le(src, pos).filter(|_| pos + 2 <= chunk_end) else { break 'chunks };
                pos += 2;
                let done = out.len() - chunk_start;
                let mut bits = 4;
                while (1usize << bits) < done && bits < 12 {
                    bits += 1;
                }
                let length_mask = 0xFFFFu16 >> bits;
                let length = (token & length_mask) as usize + 3;
                let offset = (token >> (16 - bits)) as usize + 1;
                if offset > done {
                    break 'chunks;
                }
                for _ in 0..length.min(cap - out.len()) {
                    out.push(out[out.len() - offset]);
                }
            }
        }
        pos = chunk_end;
    }
    out.truncate(cap);
    (!out.is_empty()).then_some(out)
}

/// (stream name, source offset) of each module listed in a decompressed `dir` stream.
fn modules(dir: &[u8]) -> Vec<(String, usize)> {
    let mut found: Vec<(String, usize)> = Vec::new();
    let mut current: Option<String> = None;
    let mut pos = 0;
    for _ in 0..MAX_DIR_RECORDS {
        let (Some(id), Some(size)) = (u16le(dir, pos), u32le(dir, pos + 2)) else { break };
        // PROJECTVERSION declares 4 bytes but holds 6
        let size = if id == 0x0009 { 6 } else { size as usize };
        let Some(data) = dir.get(pos + 6..(pos + 6).saturating_add(size)) else { break };
        match id {
            0x001A => current = Some(String::from_utf8_lossy(data).into_owned()),
            0x0031 => {
                if let (Some(name), Some(offset)) = (current.take(), u32le(data, 0)) {
                    found.push((name, offset as usize));
                }
            }
            _ => {}
        }
        pos += 6 + size;
    }
    found
}

/// Source of one module stream: from the `dir` offset, or else the first offset that
/// decompresses to text starting with `Attribute`.
fn module_source(stream: &[u8], offset: Option<usize>) -> Option<Vec<u8>> {
    if let Some(offset) = offset {
        return decompress(stream.get(offset..)?, MAX_MODULE_SOURCE);
    }
    let candidates = stream.iter().enumerate().filter(|(_, b)| **b == 1).map(|(i, _)| i).take(MAX_GUESSES * 8);
    candidates
        .filter_map(|i| decompress(&stream[i..], 64).filter(|head| head.starts_with(b"Attribute")).map(|_| i))
        .take(MAX_GUESSES)
        .find_map(|i| decompress(&stream[i..], MAX_MODULE_SOURCE))
}

fn check_source(ctx: &mut Ctx, source: &[u8]) {
    let lower: Vec<u8> = source.iter().map(u8::to_ascii_lowercase).collect();
    if let Some(name) = AUTOEXEC.iter().find(|n| text::has_word(&lower, n)) {
        ctx.add(Kind::OfficeAutoexecMacro, Some(String::from_utf8_lossy(name).into_owned()));
    }
    let shell_call = text::contains_any(&lower, &SHELL_CALLS)
        .or_else(|| text::has_word(&lower, b"shell").then_some(b"shell".as_slice()));
    if let Some(call) = shell_call {
        ctx.add(Kind::OfficeMacroShell, Some(String::from_utf8_lossy(call).into_owned()));
    }
    script::common_checks(ctx, &lower);
}

const NOT_MODULES: [&str; 3] = ["dir", "_VBA_PROJECT", "PROJECT"];

pub fn inspect(ctx: &mut Ctx, cfb: &Cfb) {
    let has_project = cfb.entries.iter().any(|e| e.kind == STREAM && e.name.eq_ignore_ascii_case("_VBA_PROJECT"));
    let vba_storages: Vec<usize> = cfb
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.kind == STORAGE && e.name.eq_ignore_ascii_case("VBA"))
        .map(|(i, _)| i)
        .filter(|i| cfb.child_named(*i, "dir").is_some())
        .collect();
    if !has_project && vba_storages.is_empty() {
        return;
    }
    ctx.add(Kind::OfficeVbaMacros, None);
    for storage in vba_storages {
        let listed = cfb
            .child_named(storage, "dir")
            .and_then(|dir| cfb.read(ctx, dir))
            .and_then(|raw| decompress(&raw, MAX_MODULE_SOURCE))
            .map(|dir| modules(&dir))
            .unwrap_or_default();
        let streams: Vec<(usize, String)> = cfb
            .children(storage)
            .filter(|(_, e)| e.kind == STREAM && !NOT_MODULES.iter().any(|n| e.name.eq_ignore_ascii_case(n)) && !e.name.starts_with("__SRP_"))
            .map(|(i, e)| (i, e.name.clone()))
            .collect();
        for (index, name) in streams {
            if !ctx.tick() {
                return;
            }
            let offset = listed.iter().find(|(n, _)| n.eq_ignore_ascii_case(&name)).map(|(_, o)| *o);
            let Some(stream) = cfb.read(ctx, index) else { continue };
            if let Some(source) = module_source(&stream, offset) {
                if !ctx.charge(source.len()) {
                    return;
                }
                check_source(ctx, &source);
            }
        }
    }
}

#[cfg(test)]
pub mod build {
    /// [MS-OVBA] "compression" for tests: full 4096-byte pieces as raw chunks, the tail as
    /// literal tokens (valid, just not smaller).
    pub fn compress(src: &[u8]) -> Vec<u8> {
        let mut out = vec![1u8];
        for chunk in src.chunks(4096) {
            let mut body = Vec::new();
            for group in chunk.chunks(8) {
                body.push(0u8);
                body.extend_from_slice(group);
            }
            if chunk.len() == 4096 || body.len() + 2 > 4098 {
                out.extend_from_slice(&(0x3000u16 | 0x0FFF).to_le_bytes());
                out.extend_from_slice(chunk);
                continue;
            }
            let header = 0x8000u16 | 0x3000 | ((body.len() + 2 - 3) as u16 & 0x0FFF);
            out.extend_from_slice(&header.to_le_bytes());
            out.extend(body);
        }
        out
    }

    fn record(id: u16, data: &[u8]) -> Vec<u8> {
        let mut r = id.to_le_bytes().to_vec();
        r.extend((data.len() as u32).to_le_bytes());
        r.extend_from_slice(data);
        r
    }

    /// A `dir` stream (decompressed) naming one module stream with its source offset.
    pub fn dir(module: &str, offset: u32) -> Vec<u8> {
        let mut d = record(0x0001, &[1, 0, 0, 0]);
        // PROJECTVERSION: size field 4, 6 bytes of data
        d.extend([0x09, 0x00, 0x04, 0x00, 0x00, 0x00, 1, 0, 0, 0, 1, 0]);
        d.extend(record(0x000F, &[1, 0]));
        d.extend(record(0x0019, module.as_bytes()));
        d.extend(record(0x001A, module.as_bytes()));
        d.extend(record(0x0032, &module.encode_utf16().flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>()));
        d.extend(record(0x0031, &offset.to_le_bytes()));
        d.extend(record(0x002B, &[]));
        d.extend(record(0x0010, &[]));
        d
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    #[test]
    fn roundtrip_and_copy_tokens() {
        let text = b"Attribute VB_Name = \"Module1\"\r\nSub AutoOpen()\r\nEnd Sub\r\n".repeat(200);
        assert_eq!(decompress(&compress(&text), usize::MAX).unwrap(), text);
        // example of [MS-OVBA] 3.2: "#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"
        let compressed = [
            0x01, 0x2F, 0xB0, 0x00, 0x23, 0x61, 0x61, 0x61, 0x62, 0x63, 0x64, 0x65, 0x82, 0x66, 0x00, 0x70, 0x61, 0x67, 0x68, 0x69, 0x6A,
            0x01, 0x38, 0x08, 0x61, 0x6B, 0x6C, 0x00, 0x30, 0x6D, 0x6E, 0x6F, 0x70, 0x06, 0x71, 0x02, 0x70, 0x04, 0x10, 0x72, 0x73, 0x74,
            0x75, 0x76, 0x10, 0x77, 0x78, 0x79, 0x7A, 0x00, 0x3C,
        ];
        assert_eq!(decompress(&compressed, usize::MAX).unwrap(), b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa");
        assert_eq!(decompress(&compress(&text), 10).unwrap().len(), 10);
        assert!(decompress(&[1, 0xFF, 0xFF, 1], 100).is_none());
    }

    #[test]
    fn reads_module_offsets() {
        assert_eq!(modules(&dir("Module1", 42)), vec![("Module1".to_string(), 42)]);
        let mut stream = vec![0u8; 42];
        stream.extend(compress(b"Attribute VB_Name = \"Module1\""));
        assert!(module_source(&stream, None).unwrap().starts_with(b"Attribute"));
    }
}
