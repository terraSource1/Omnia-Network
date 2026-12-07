// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Byte-level text helpers shared by the detectors.

/// Text detectors look at most at this many bytes of a file.
pub const TEXT_CAP: usize = 4 * 1024 * 1024;
const EVIDENCE_CHARS: usize = 120;

/// First position of `needle` in `hay` at or after `from`.
pub fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= hay.len() || hay.len() - from < needle.len() {
        return None;
    }
    let first = needle[0];
    let last_start = hay.len() - needle.len();
    let mut i = from;
    while i <= last_start {
        match hay[i..=last_start].iter().position(|&b| b == first) {
            None => return None,
            Some(p) => {
                i += p;
                if &hay[i..i + needle.len()] == needle {
                    return Some(i);
                }
                i += 1;
            }
        }
    }
    None
}

pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    find(hay, needle, 0).is_some()
}

/// The first of `needles` found in `hay`.
pub fn contains_any<'n>(hay: &[u8], needles: &[&'n [u8]]) -> Option<&'n [u8]> {
    needles.iter().copied().find(|n| contains(hay, n))
}

pub fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Position of `word` where the byte before it is not part of an identifier (nor `.`/`:`,
/// so `x.load(` is not `load(`).
pub fn find_word(hay: &[u8], word: &[u8]) -> Option<usize> {
    let mut from = 0;
    while let Some(i) = find(hay, word, from) {
        let before_ok = i == 0 || !(is_ident(hay[i - 1]) || hay[i - 1] == b'.' || hay[i - 1] == b':');
        let after_ok = word.last().is_some_and(|l| !is_ident(*l)) || hay.get(i + word.len()).is_none_or(|b| !is_ident(*b));
        if before_ok && after_ok {
            return Some(i);
        }
        from = i + 1;
    }
    None
}

pub fn has_word(hay: &[u8], word: &[u8]) -> bool {
    find_word(hay, word).is_some()
}

/// Lowercase copy of a text file (at most [`TEXT_CAP`] bytes); UTF-16LE with a BOM is reduced
/// to its low bytes, so `powershell` written in UTF-16 still matches.
pub fn lower(bytes: &[u8]) -> Vec<u8> {
    let bytes = &bytes[..bytes.len().min(TEXT_CAP)];
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return bytes[2..].iter().step_by(2).map(u8::to_ascii_lowercase).collect();
    }
    bytes.iter().map(u8::to_ascii_lowercase).collect()
}

/// No NUL byte in the first 4 KiB (or a UTF-16LE BOM).
pub fn is_text(bytes: &[u8]) -> bool {
    !bytes.is_empty() && (bytes.starts_with(&[0xFF, 0xFE]) || !bytes[..bytes.len().min(4096)].contains(&0))
}

fn is_base64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'='
}

/// Longest run of base64 characters.
pub fn longest_base64(hay: &[u8]) -> usize {
    longest_run(hay, is_base64)
}

pub fn longest_run(hay: &[u8], pred: impl Fn(u8) -> bool) -> usize {
    let (mut best, mut run) = (0, 0);
    for &b in hay {
        if pred(b) {
            run += 1;
            best = best.max(run);
        } else {
            run = 0;
        }
    }
    best
}

/// Base64 run starting at `at` (after optional spaces and quotes).
pub fn base64_after(hay: &[u8], at: usize) -> usize {
    let mut i = at;
    while i < hay.len() && matches!(hay[i], b' ' | b'\t' | b'"' | b'\'') {
        i += 1;
    }
    hay[i..].iter().take_while(|b| is_base64(**b)).count()
}

/// Printable ASCII of `bytes` (others become `?`), at most 120 characters, trimmed.
pub fn clean(bytes: &[u8]) -> String {
    let s: String = bytes
        .iter()
        .take(EVIDENCE_CHARS)
        .map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '?' })
        .collect();
    s.trim().to_string()
}

pub fn u16le(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

pub fn u32le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

pub fn u32be(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// A Windows PE program: `MZ` and the `PE\0\0` header where `e_lfanew` points.
pub fn is_pe(bytes: &[u8]) -> bool {
    bytes.starts_with(b"MZ")
        && u32le(bytes, 0x3c).is_some_and(|off| bytes.get(off as usize..(off as usize).saturating_add(4)) == Some(b"PE\0\0"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_and_words() {
        assert_eq!(find(b"abcabc", b"cab", 0), Some(2));
        assert_eq!(find(b"abc", b"abcd", 0), None);
        assert_eq!(find(b"abc", b"c", 5), None);
        assert!(has_word(b"x = load(s)", b"load("));
        assert!(!has_word(b"payload(s)", b"load("));
        assert!(!has_word(b"x.load(s)", b"load("));
        assert!(has_word(b"sub autoopen()", b"autoopen"));
        assert!(!has_word(b"sub autoopenx()", b"autoopen"));
    }

    #[test]
    fn utf16_and_runs() {
        let utf16: Vec<u8> = [0xFF, 0xFE].into_iter().chain("IEX".bytes().flat_map(|b| [b, 0])).collect();
        assert_eq!(lower(&utf16), b"iex");
        assert_eq!(longest_base64(b"ab cdef== x"), 6);
        assert_eq!(base64_after(b"-enc 'QUJD'", 4), 4);
        assert_eq!(clean(b" a\x00b "), "a?b");
    }
}
