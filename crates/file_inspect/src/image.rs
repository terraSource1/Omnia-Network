// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Images (PNG, JPEG, GIF): the real end of the image is found by walking its structure; data
//! after it is reported, and named when it is an archive, a program or a script (polyglot).
//! Text metadata (PNG text chunks, JPEG APP/COM segments, GIF extensions) is checked for script
//! code.

use crate::budget::{Codec, Ctx};
use crate::text::{self, u32be};
use crate::Kind;

/// Trailing bytes tolerated (some encoders pad); zero or 0xFF padding is ignored too.
const TRAILING_TOLERANCE: usize = 32;
const MAX_META_BYTES: usize = 1024 * 1024;

const SCRIPT_MARKERS: [&[u8]; 10] = [
    b"<script", b"<?php", b"eval(", b"powershell", b"wscript.shell", b"base64_decode(", b"system(", b"shell_exec(", b"activexobject", b"<%@",
];

pub fn is_image(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x89PNG\r\n\x1a\n") || bytes.starts_with(&[0xFF, 0xD8, 0xFF]) || bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")
}

/// End offset of the image and its metadata texts.
struct Parsed {
    end: Option<usize>,
    meta: Vec<u8>,
}

fn push_meta(meta: &mut Vec<u8>, data: &[u8]) {
    let room = MAX_META_BYTES.saturating_sub(meta.len());
    meta.extend(data.iter().take(room).map(u8::to_ascii_lowercase));
    meta.push(b'\n');
}

fn png(ctx: &mut Ctx, b: &[u8]) -> Parsed {
    let mut p = Parsed { end: None, meta: Vec::new() };
    let mut pos = 8;
    while ctx.tick() {
        let Some(len) = u32be(b, pos).map(|l| l as usize) else { break };
        let Some(kind) = b.get(pos + 4..pos + 8) else { break };
        let Some(data) = b.get(pos + 8..(pos + 8).saturating_add(len)) else { break };
        match kind {
            b"tEXt" => push_meta(&mut p.meta, data),
            b"zTXt" => {
                if let Some(nul) = data.iter().position(|&c| c == 0) {
                    push_meta(&mut p.meta, &data[..nul]);
                    if let Some(text) = data.get(nul + 2..).and_then(|z| ctx.inflate(z, Codec::Zlib)) {
                        push_meta(&mut p.meta, &text);
                    }
                }
            }
            b"iTXt" => {
                // keyword \0 flag method language \0 translated \0 text
                let parts: Vec<&[u8]> = data.splitn(2, |&c| c == 0).collect();
                if let [keyword, rest] = parts[..] {
                    push_meta(&mut p.meta, keyword);
                    let compressed = rest.first() == Some(&1);
                    let rest = rest.get(2..).unwrap_or_default();
                    let body = rest.splitn(3, |&c| c == 0).nth(2).unwrap_or_default();
                    if compressed {
                        if let Some(text) = ctx.inflate(body, Codec::Zlib) {
                            push_meta(&mut p.meta, &text);
                        }
                    } else {
                        push_meta(&mut p.meta, body);
                    }
                }
            }
            _ => {}
        }
        pos = pos + 12 + len;
        if kind == b"IEND" {
            p.end = Some(pos.min(b.len()));
            break;
        }
    }
    p
}

fn jpeg(ctx: &mut Ctx, b: &[u8]) -> Parsed {
    let mut p = Parsed { end: None, meta: Vec::new() };
    let mut pos = 2;
    while ctx.tick() {
        while b.get(pos) == Some(&0xFF) && b.get(pos + 1) == Some(&0xFF) {
            pos += 1;
        }
        if b.get(pos) != Some(&0xFF) {
            break;
        }
        let Some(&marker) = b.get(pos + 1) else { break };
        pos += 2;
        match marker {
            0xD9 => {
                p.end = Some(pos);
                break;
            }
            0x01 | 0xD0..=0xD7 => continue,
            _ => {}
        }
        let Some(len) = b.get(pos..pos + 2).map(|l| u16::from_be_bytes([l[0], l[1]]) as usize) else { break };
        if len < 2 {
            break;
        }
        let Some(data) = b.get(pos + 2..pos + len) else { break };
        if (0xE0..=0xEF).contains(&marker) || marker == 0xFE {
            push_meta(&mut p.meta, data);
        }
        pos += len;
        if marker == 0xDA {
            // entropy-coded data runs to the next marker that is not a stuffed byte or a restart
            let mut i = pos;
            while i + 1 < b.len() && !(b[i] == 0xFF && b[i + 1] != 0 && !(0xD0..=0xD7).contains(&b[i + 1])) {
                i += 1;
            }
            pos = i;
        }
    }
    p
}

fn sub_blocks(ctx: &mut Ctx, b: &[u8], mut pos: usize, meta: Option<&mut Vec<u8>>) -> Option<usize> {
    let mut collected = Vec::new();
    loop {
        if !ctx.tick() {
            return None;
        }
        let size = *b.get(pos)? as usize;
        pos += 1;
        if size == 0 {
            break;
        }
        if meta.is_some() && collected.len() < MAX_META_BYTES {
            collected.extend_from_slice(b.get(pos..pos + size)?);
        }
        pos += size;
    }
    if let Some(meta) = meta {
        push_meta(meta, &collected);
    }
    Some(pos)
}

fn gif(ctx: &mut Ctx, b: &[u8]) -> Parsed {
    let mut p = Parsed { end: None, meta: Vec::new() };
    let Some(&flags) = b.get(10) else { return p };
    let mut pos = 13 + if flags & 0x80 != 0 { 3 << ((flags & 7) + 1) } else { 0 };
    while ctx.tick() {
        match b.get(pos) {
            Some(0x3B) => {
                p.end = Some(pos + 1);
                break;
            }
            Some(0x21) => {
                let Some(&label) = b.get(pos + 1) else { break };
                let text = matches!(label, 0xFE | 0x01 | 0xFF);
                match sub_blocks(ctx, b, pos + 2, text.then_some(&mut p.meta)) {
                    Some(next) => pos = next,
                    None => break,
                }
            }
            Some(0x2C) => {
                let Some(&local) = b.get(pos + 9) else { break };
                pos += 10 + if local & 0x80 != 0 { 3 << ((local & 7) + 1) } else { 0 };
                // LZW minimum code size, then the data sub-blocks
                match sub_blocks(ctx, b, pos + 1, None) {
                    Some(next) => pos = next,
                    None => break,
                }
            }
            _ => break,
        }
    }
    p
}

/// What hides after the end of the image, if it is recognisable.
fn polyglot(trailing: &[u8]) -> Option<&'static str> {
    let head = &trailing[..trailing.len().min(4096)];
    if text::contains(head, b"PK\x03\x04") || head.starts_with(b"Rar!") || head.starts_with(b"7z\xBC\xAF") {
        return Some("archive");
    }
    if head.windows(2).enumerate().any(|(i, w)| w == b"MZ" && text::is_pe(&trailing[i..])) {
        return Some("program");
    }
    if head.starts_with(b"%PDF") {
        return Some("pdf");
    }
    let lower: Vec<u8> = head.iter().map(u8::to_ascii_lowercase).collect();
    text::contains_any(&lower, &SCRIPT_MARKERS).map(|_| "script")
}

pub fn inspect(ctx: &mut Ctx, bytes: &[u8]) {
    let parsed = if bytes.starts_with(b"\x89PNG") {
        png(ctx, bytes)
    } else if bytes.starts_with(&[0xFF, 0xD8]) {
        jpeg(ctx, bytes)
    } else {
        gif(ctx, bytes)
    };
    if let Some(marker) = text::contains_any(&parsed.meta, &SCRIPT_MARKERS) {
        ctx.add(Kind::ImageMetadataScript, Some(text::clean(marker)));
    }
    let Some(end) = parsed.end else { return };
    let trailing = &bytes[end.min(bytes.len())..];
    if trailing.len() <= TRAILING_TOLERANCE || trailing.iter().all(|&b| b == 0 || b == 0xFF) {
        return;
    }
    ctx.add(Kind::ImageTrailingData, Some(format!("{} bytes", trailing.len())));
    if let Some(what) = polyglot(trailing) {
        ctx.add(Kind::ImagePolyglot, Some(what.into()));
    }
}
