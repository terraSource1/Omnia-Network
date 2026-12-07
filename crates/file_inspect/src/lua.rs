// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Lua: source scripts (encoded code passed to `loadstring`/`load`, `os.execute`, `io.popen`,
//! `ffi`, network downloads, obfuscation), compiled bytecode (`.luac`, LuaJIT) and the trio of
//! Lua malware (an interpreter `luajit.exe` / `lua51.dll` next to an obfuscated script).

use crate::budget::Ctx;
use crate::text::{self, has_word};
use crate::{Finding, Kind};

/// An encoded blob: a base64 run of this length...
const BASE64_RUN: usize = 256;
/// ... or this many `\ddd` / `\xhh` escapes ...
const ESCAPES: usize = 64;
/// ... or this many numbers in `string.char(...)` calls.
const CHAR_ARGS: usize = 64;
/// A line longer than this with almost no spaces is packed code.
const PACKED_LINE: usize = 5000;
/// Identifiers made only of `I`, `l`, `1` and `_` (IronBrew/Prometheus-style renaming).
const CONFUSABLE_IDENTS: usize = 40;

pub fn is_bytecode(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x1bLua") || bytes.starts_with(b"\x1bLJ")
}

pub fn bytecode(ctx: &mut Ctx, bytes: &[u8]) {
    if bytes.starts_with(b"\x1bLJ") {
        ctx.add(Kind::LuaJitBytecode, Some(format!("LuaJIT bytecode v{}", bytes.get(3).copied().unwrap_or(0))));
    } else if let Some(v @ 0x50..=0x55) = bytes.get(4).copied() {
        ctx.add(Kind::LuaBytecode, Some(format!("Lua {}.{}", v >> 4, v & 0xF)));
    }
}

fn escapes(lower: &[u8]) -> usize {
    lower.windows(2).filter(|w| w[0] == b'\\' && (w[1].is_ascii_digit() || w[1] == b'x')).count()
}

/// Numbers passed to `string.char(` calls (sum over all calls).
fn char_args(lower: &[u8]) -> usize {
    let mut total = 0;
    let mut from = 0;
    while let Some(i) = text::find(lower, b"char(", from) {
        let args = lower[i + 5..].iter().take_while(|b| **b != b')').take(100_000);
        total += args.fold((0usize, false), |(n, in_num), &b| {
            let digit = b.is_ascii_digit();
            (n + usize::from(digit && !in_num), digit)
        }).0;
        from = i + 5;
    }
    total
}

fn confusable_idents(raw: &[u8]) -> usize {
    raw.split(|b| !text::is_ident(*b))
        .filter(|w| w.len() >= 6 && w.iter().all(|b| matches!(b, b'I' | b'l' | b'1' | b'_')) && w.iter().any(|b| *b == b'I') && w.iter().any(|b| *b == b'l'))
        .count()
}

fn packed_line(raw: &[u8]) -> bool {
    raw.split(|b| *b == b'\n').any(|line| line.len() > PACKED_LINE && line.iter().filter(|b| **b == b' ').count() * 50 < line.len())
}

/// `raw` is the text, `lower` its lowercase copy.
pub fn source(ctx: &mut Ctx, raw: &[u8], lower: &[u8]) {
    let escape_count = escapes(lower);
    let encoded = text::longest_base64(lower) >= BASE64_RUN || escape_count >= ESCAPES || char_args(lower) >= CHAR_ARGS;
    let loads = has_word(lower, b"loadstring") || has_word(lower, b"load(") || has_word(lower, b"load (");
    if loads && encoded {
        ctx.add(Kind::LuaLoadEncoded, None);
    }
    if text::contains(lower, b"os.execute") {
        ctx.add(Kind::LuaOsExecute, None);
    }
    if text::contains(lower, b"io.popen") {
        ctx.add(Kind::LuaIoPopen, None);
    }
    if text::contains(lower, b"require(\"ffi\")") || text::contains(lower, b"require \"ffi\"") || text::contains(lower, b"require('ffi')") || text::contains(lower, b"ffi.cdef") {
        ctx.add(Kind::LuaFfi, None);
    }
    let network: [&[u8]; 7] = [b"socket.http", b"http.request", b"urldownloadtofile", b"winhttp", b"curl ", b"wget ", b"invoke-webrequest"];
    if let Some(hit) = text::contains_any(lower, &network) {
        ctx.add(Kind::LuaNetworkDownload, Some(text::clean(hit)));
    }
    let signals = [
        packed_line(raw),
        confusable_idents(raw) >= CONFUSABLE_IDENTS,
        escape_count >= ESCAPES * 4,
        has_word(lower, b"getfenv") && loads,
    ];
    if signals.iter().filter(|s| **s).count() >= 2 || (signals[0] && encoded) {
        ctx.add(Kind::LuaObfuscated, None);
    }
}

const INTERPRETERS: [&str; 4] = ["luajit.exe", "lua51.dll", "lua5.1.dll", "luajit.dll"];

pub fn trio(file_names: &[&str], flagged_lua: &[&str]) -> Option<Finding> {
    let interpreter = file_names.iter().find(|n| INTERPRETERS.iter().any(|i| n.eq_ignore_ascii_case(i)))?;
    let script = flagged_lua.first()?;
    Some(Finding { kind: Kind::LuaMalwareTrio, evidence: Some(text::clean(format!("{interpreter} + {script}").as_bytes())) })
}
