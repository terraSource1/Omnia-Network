// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Version comparison for matching. Three schemes:
//! - `Generic` (NVD CPE versions, Windows applications, firmware, Alpine): segments of digits and
//!   letters; a letter segment where the other version has ended (`1.0rc1` against `1.0`) sorts
//!   before it, as pre-releases do.
//! - `Rpm` (AlmaLinux, Rocky Linux): `rpmvercmp` with the epoch (`2:1.0-3.el8`).
//!
//! A version that cannot be read (no digit, too long, control characters) is `None`: the caller
//! reports the item as "not identified" instead of guessing.

use std::cmp::Ordering;

const MAX_VERSION_CHARS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Generic,
    Rpm,
}

/// A version text Omnia can compare: trimmed, lower-case, with at least one digit.
pub fn normalise(raw: &str) -> Option<String> {
    let v = raw.trim().trim_start_matches(['v', 'V']).to_ascii_lowercase();
    if v.is_empty() || v.chars().count() > MAX_VERSION_CHARS || v.chars().any(char::is_control) || !v.bytes().any(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(v)
}

#[derive(Debug, PartialEq)]
enum Seg<'a> {
    Num(&'a str),
    Alpha(&'a str),
}

fn segments(v: &str) -> Vec<Seg<'_>> {
    let mut out = Vec::new();
    let bytes = v.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        if bytes[i].is_ascii_digit() {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            out.push(Seg::Num(&v[start..i]));
        } else if bytes[i].is_ascii_alphabetic() {
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            out.push(Seg::Alpha(&v[start..i]));
        } else {
            i += 1;
        }
    }
    out
}

fn cmp_num(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.trim_start_matches('0'), b.trim_start_matches('0'));
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn generic_cmp(a: &str, b: &str) -> Ordering {
    let (sa, sb) = (segments(a), segments(b));
    for i in 0..sa.len().max(sb.len()) {
        let ord = match (sa.get(i), sb.get(i)) {
            (Some(Seg::Num(x)), Some(Seg::Num(y))) => cmp_num(x, y),
            (Some(Seg::Alpha(x)), Some(Seg::Alpha(y))) => x.cmp(y),
            // a number outranks letters at the same place (1.0.1 > 1.0a)
            (Some(Seg::Num(_)), Some(Seg::Alpha(_))) => Ordering::Greater,
            (Some(Seg::Alpha(_)), Some(Seg::Num(_))) => Ordering::Less,
            // 1.0rc1 < 1.0, 1.0.1 > 1.0
            (Some(Seg::Alpha(_)), None) => Ordering::Less,
            (None, Some(Seg::Alpha(_))) => Ordering::Greater,
            (Some(Seg::Num(_)), None) => Ordering::Greater,
            (None, Some(Seg::Num(_))) => Ordering::Less,
            (None, None) => Ordering::Equal,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

/// rpm's `rpmvercmp` on one version or release string (with `~` sorting before everything).
fn rpmvercmp(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    loop {
        // skip separators, but not the tilde
        let separator = |c: &u8| !c.is_ascii_alphanumeric() && *c != b'~';
        while a.first().is_some_and(separator) {
            a = &a[1..];
        }
        while b.first().is_some_and(separator) {
            b = &b[1..];
        }
        match (a.first() == Some(&b'~'), b.first() == Some(&b'~')) {
            (true, true) => {
                a = &a[1..];
                b = &b[1..];
                continue;
            }
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        if a.is_empty() || b.is_empty() {
            // the one with something left is newer
            return a.len().min(1).cmp(&b.len().min(1));
        }
        let numeric = a[0].is_ascii_digit();
        let take = |s: &[u8]| s.iter().take_while(|c| if numeric { c.is_ascii_digit() } else { c.is_ascii_alphabetic() }).count();
        let (la, lb) = (take(a), take(b));
        if lb == 0 {
            // a number against letters: the number is newer
            return if numeric { Ordering::Greater } else { Ordering::Less };
        }
        let (sa, sb) = (std::str::from_utf8(&a[..la]).unwrap_or(""), std::str::from_utf8(&b[..lb]).unwrap_or(""));
        let ord = if numeric { cmp_num(sa, sb) } else { sa.cmp(sb) };
        if ord != Ordering::Equal {
            return ord;
        }
        a = &a[la..];
        b = &b[lb..];
    }
}

fn split_epoch(v: &str) -> (u64, &str) {
    match v.split_once(':') {
        Some((e, rest)) if !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()) => (e.parse().unwrap_or(0), rest),
        _ => (0, v),
    }
}

fn rpm_cmp(a: &str, b: &str) -> Ordering {
    let ((ea, va), (eb, vb)) = (split_epoch(a), split_epoch(b));
    if ea != eb {
        return ea.cmp(&eb);
    }
    let (ver_a, rel_a) = va.rsplit_once('-').map_or((va, None), |(v, r)| (v, Some(r)));
    let (ver_b, rel_b) = vb.rsplit_once('-').map_or((vb, None), |(v, r)| (v, Some(r)));
    rpmvercmp(ver_a, ver_b).then_with(|| match (rel_a, rel_b) {
        // a bound without a release matches every release of that version
        (Some(x), Some(y)) => rpmvercmp(x, y),
        _ => Ordering::Equal,
    })
}

/// Compares two normalised versions.
pub fn compare(scheme: Scheme, a: &str, b: &str) -> Ordering {
    match scheme {
        Scheme::Generic => generic_cmp(a, b),
        Scheme::Rpm => rpm_cmp(a, b),
    }
}

/// The bounds of one affected range as stored (empty text = no bound).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Range {
    pub exact: String,
    pub start_incl: String,
    pub start_excl: String,
    pub end_incl: String,
    pub end_excl: String,
}

impl Range {
    /// Whether `version` (normalised) falls in the range. An exact version must be equal; a range
    /// without any bound means "every version" (NVD lists some products that way). An unknown
    /// version (empty: a device or biomedical product whose version nobody could read) may be
    /// any version, so every range applies; such findings are "probable — check the version".
    pub fn contains(&self, scheme: Scheme, version: &str) -> bool {
        if version.is_empty() {
            return true;
        }
        let cmp = |bound: &str| normalise(bound).map(|b| compare(scheme, version, &b));
        if !self.exact.is_empty() {
            return cmp(&self.exact) == Some(Ordering::Equal);
        }
        let ok_start_incl = self.start_incl.is_empty() || matches!(cmp(&self.start_incl), Some(Ordering::Greater | Ordering::Equal));
        let ok_start_excl = self.start_excl.is_empty() || cmp(&self.start_excl) == Some(Ordering::Greater);
        let ok_end_incl = self.end_incl.is_empty() || matches!(cmp(&self.end_incl), Some(Ordering::Less | Ordering::Equal));
        let ok_end_excl = self.end_excl.is_empty() || cmp(&self.end_excl) == Some(Ordering::Less);
        ok_start_incl && ok_start_excl && ok_end_incl && ok_end_excl
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(a: &str, b: &str) -> Ordering {
        compare(Scheme::Generic, &normalise(a).unwrap(), &normalise(b).unwrap())
    }

    #[test]
    fn generic_order() {
        assert_eq!(g("1.10", "1.9"), Ordering::Greater);
        assert_eq!(g("118.0.1", "118.0"), Ordering::Greater);
        assert_eq!(g("1.0rc1", "1.0"), Ordering::Less);
        assert_eq!(g("v2.0", "2.0"), Ordering::Equal);
        assert_eq!(g("15.2(4)E10", "15.2(4)e9"), Ordering::Greater);
        assert_eq!(g("007", "7"), Ordering::Equal);
        assert_eq!(g("23.01", "22.01"), Ordering::Greater);
    }

    #[test]
    fn unreadable_versions_are_none() {
        for bad in ["", "  ", "latest", "unknown", "\u{7}1.0", &"9".repeat(65)] {
            assert!(normalise(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn rpm_order() {
        let r = |a: &str, b: &str| compare(Scheme::Rpm, a, b);
        assert_eq!(r("1:1.0-1.el8", "2.0-1.el8"), Ordering::Greater, "epoch wins");
        assert_eq!(r("2.4.37-56.el8", "2.4.37-60.el8"), Ordering::Less);
        assert_eq!(r("1.0~rc1-1", "1.0-1"), Ordering::Less);
        assert_eq!(r("1.0.1-1", "1.0-1"), Ordering::Greater);
        assert_eq!(r("1.0a-1", "1.0.1-1"), Ordering::Less);
        assert_eq!(r("3.0.7-1.el9", "3.0.7-1.el9"), Ordering::Equal);
    }

    #[test]
    fn ranges() {
        let r = Range { start_incl: "1.0".into(), end_excl: "1.5".into(), ..Default::default() };
        assert!(r.contains(Scheme::Generic, "1.0"));
        assert!(r.contains(Scheme::Generic, "1.4.9"));
        assert!(!r.contains(Scheme::Generic, "1.5"));
        assert!(!r.contains(Scheme::Generic, "0.9"));
        let exact = Range { exact: "15.2(4)e10".into(), ..Default::default() };
        assert!(exact.contains(Scheme::Generic, "15.2(4)e10"));
        assert!(!exact.contains(Scheme::Generic, "15.2(4)e11"));
        assert!(Range::default().contains(Scheme::Generic, "3.1"));
        // an unknown version may be any: every range and exact version applies ("probable")
        assert!(r.contains(Scheme::Generic, ""));
        assert!(exact.contains(Scheme::Generic, ""));
    }
}
