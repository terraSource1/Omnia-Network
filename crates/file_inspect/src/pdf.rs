// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! PDF: name tokens (`/JavaScript`, `/OpenAction`, `/Launch`, ...) in the file and in every
//! decompressed stream (object streams included), `/URI` targets that are raw IPs, and embedded
//! files (inspected one level deeper).

use crate::budget::{Codec, Ctx};
use crate::text::{self, find};
use crate::{detect, Kind};

/// How far before `stream` the stream dictionary is looked for.
const DICT_LOOKBACK: usize = 2048;
/// Names read per dictionary.
const MAX_DICT_NAMES: usize = 256;
const MAX_URI_BYTES: usize = 2048;

fn is_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'/' | b'[' | b']' | b'<' | b'>' | b'(' | b')' | b'{' | b'}' | b'%' | 0)
}

/// The name starting after the `/` at `at`: (decoded name, whether `#xx` escapes were used,
/// end position).
fn read_name(bytes: &[u8], at: usize) -> (Vec<u8>, bool, usize) {
    let mut name = Vec::new();
    let mut escaped = false;
    let mut i = at;
    while i < bytes.len() && !is_delimiter(bytes[i]) && name.len() < 128 {
        if bytes[i] == b'#' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz"), 16) {
                name.push(v);
                escaped = true;
                i += 3;
                continue;
            }
        }
        name.push(bytes[i]);
        i += 1;
    }
    (name, escaped, i)
}

const WATCHED: [(&[u8], Kind); 7] = [
    (b"JavaScript", Kind::PdfJavascript),
    (b"JS", Kind::PdfJavascript),
    (b"OpenAction", Kind::PdfAutoAction),
    (b"AA", Kind::PdfAutoAction),
    (b"Launch", Kind::PdfLaunch),
    (b"EmbeddedFile", Kind::PdfEmbeddedFile),
    (b"EmbeddedFiles", Kind::PdfEmbeddedFile),
];

/// Every name of `bytes`: watched keywords, escaped keywords, `/URI` targets.
fn scan_names(ctx: &mut Ctx, bytes: &[u8]) {
    let mut pos = 0;
    while let Some(slash) = bytes[pos..].iter().position(|&b| b == b'/').map(|p| p + pos) {
        let (name, escaped, end) = read_name(bytes, slash + 1);
        pos = end.max(slash + 1);
        if let Some((_, kind)) = WATCHED.iter().find(|(n, _)| *n == name.as_slice()) {
            ctx.add(*kind, None);
            if escaped {
                ctx.add(Kind::PdfObfuscatedName, Some(format!("/{}", String::from_utf8_lossy(&name))));
            }
        } else if name == b"URI" {
            if escaped {
                ctx.add(Kind::PdfObfuscatedName, Some("/URI".into()));
            }
            if let Some(host) = read_string(bytes, end).as_deref().and_then(raw_ip_host) {
                ctx.add(Kind::PdfUriRawIp, Some(host));
            }
        }
    }
}

/// A literal `( ... )` or hex `< ... >` string after optional whitespace at `at`.
fn read_string(bytes: &[u8], at: usize) -> Option<Vec<u8>> {
    let mut i = at;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut out = Vec::new();
    match bytes.get(i)? {
        b'(' => {
            let mut depth = 1;
            i += 1;
            while i < bytes.len() && out.len() < MAX_URI_BYTES {
                match bytes[i] {
                    b'\\' => {
                        i += 1;
                        if let Some(&c) = bytes.get(i) {
                            out.push(match c {
                                b'n' => b'\n',
                                b'r' => b'\r',
                                b't' => b'\t',
                                other => other,
                            });
                        }
                    }
                    b'(' => {
                        depth += 1;
                        out.push(b'(');
                    }
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                        out.push(b')');
                    }
                    other => out.push(other),
                }
                i += 1;
            }
        }
        b'<' => {
            let hex: Vec<u8> = bytes[i + 1..].iter().take(MAX_URI_BYTES * 2).take_while(|b| **b != b'>').copied().filter(u8::is_ascii_hexdigit).collect();
            out = hex.chunks(2).filter_map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()).collect();
        }
        _ => return None,
    }
    Some(out)
}

/// The host of a URL when it is an IPv4 or IPv6 literal.
pub(crate) fn raw_ip_host(url: &[u8]) -> Option<String> {
    let url = String::from_utf8_lossy(url);
    let rest = url.trim().split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    if host.starts_with('[') {
        let inner = host[1..].split(']').next()?;
        return inner.parse::<std::net::Ipv6Addr>().ok().map(|_| host.to_string());
    }
    let host = host.split(':').next()?;
    host.parse::<std::net::Ipv4Addr>().ok().map(|_| host.to_string())
}

fn trim_eol(data: &[u8]) -> &[u8] {
    let mut end = data.len();
    while end > 0 && matches!(data[end - 1], b'\r' | b'\n') {
        end -= 1;
    }
    &data[..end]
}

fn hex_decode(data: &[u8]) -> Vec<u8> {
    let digits: Vec<u8> = data.iter().take_while(|b| **b != b'>').copied().filter(u8::is_ascii_hexdigit).collect();
    digits.chunks(2).map(|c| {
        let hi = (c[0] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = c.get(1).and_then(|l| (*l as char).to_digit(16)).unwrap_or(0) as u8;
        hi << 4 | lo
    }).collect()
}

/// Decoded names of a stream dictionary.
fn dict_names(dict: &[u8]) -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    let mut pos = 0;
    while let Some(slash) = dict[pos..].iter().position(|&b| b == b'/').map(|p| p + pos) {
        let (name, _, end) = read_name(dict, slash + 1);
        pos = end.max(slash + 1);
        names.push(name);
        if names.len() >= MAX_DICT_NAMES {
            break;
        }
    }
    names
}

pub fn inspect(ctx: &mut Ctx, bytes: &[u8]) {
    scan_names(ctx, bytes);
    let mut pos = 0;
    while let Some(s) = find(bytes, b"stream", pos) {
        if !ctx.tick() {
            return;
        }
        pos = s + 6;
        if s >= 3 && &bytes[s - 3..s] == b"end" {
            continue;
        }
        let start = if bytes[pos..].starts_with(b"\r\n") {
            pos + 2
        } else if bytes[pos..].starts_with(b"\n") || bytes[pos..].starts_with(b"\r") {
            pos + 1
        } else {
            continue;
        };
        let end = find(bytes, b"endstream", start).unwrap_or(bytes.len());
        pos = end;
        let window = &bytes[s.saturating_sub(DICT_LOOKBACK)..s];
        let dict = match text::find(window, b"obj", 0) {
            Some(_) => &window[window.windows(3).rposition(|w| w == b"obj").unwrap_or(0)..],
            None => window,
        };
        let names = dict_names(dict);
        let has = |n: &[u8]| names.iter().any(|x| x == n);
        let data = trim_eol(&bytes[start..end]);
        let decoded = if has(b"FlateDecode") || has(b"Fl") {
            ctx.inflate(data, Codec::Zlib)
        } else if has(b"ASCIIHexDecode") || has(b"AHx") {
            let out = hex_decode(data);
            ctx.charge(out.len()).then_some(out)
        } else if names.iter().any(|n| n.ends_with(b"Decode") || n == b"DCT" || n == b"LZW") {
            None
        } else {
            Some(data.to_vec())
        };
        let Some(decoded) = decoded else { continue };
        scan_names(ctx, &decoded);
        let embedded = has(b"EmbeddedFile");
        if text::is_pe(&decoded) {
            ctx.add(Kind::PdfEmbeddedExecutable, None);
        }
        if embedded {
            ctx.add(Kind::PdfEmbeddedFile, None);
            ctx.nested(|ctx| detect(ctx, "embedded", &decoded));
        }
        if !ctx.alive() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert_eq!(raw_ip_host(b"http://192.168.1.10/x.exe").as_deref(), Some("192.168.1.10"));
        assert_eq!(raw_ip_host(b"https://user@10.0.0.1:8080/").as_deref(), Some("10.0.0.1"));
        assert_eq!(raw_ip_host(b"http://[::1]/a").as_deref(), Some("[::1]"));
        assert_eq!(raw_ip_host(b"https://example.com/"), None);
        assert_eq!(raw_ip_host(b"http://999.1.1.1/"), None);
    }

    #[test]
    fn names_and_strings() {
        assert_eq!(read_name(b"J#61vaScript ", 0), (b"JavaScript".to_vec(), true, 12));
        assert_eq!(read_string(b" (a\\)b)", 0).unwrap(), b"a)b");
        assert_eq!(read_string(b"<687474703a2f2f>", 0).unwrap(), b"http://");
    }
}
