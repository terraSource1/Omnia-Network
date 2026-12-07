// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Time-based one-time passwords (RFC 6238 over RFC 4226 HOTP): HMAC-SHA1, 6 digits, 30 s
//! steps, accepted one step either side for clock drift. Also the secrets, the `otpauth://`
//! URI authenticator apps scan, its QR code (SVG, drawn here, no outside service) and the
//! single-use recovery codes.

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub const DIGITS: u32 = 6;
pub const STEP_SECS: u64 = 30;
/// Steps accepted either side of the current one.
pub const DRIFT_STEPS: u64 = 1;
pub const SECRET_BYTES: usize = 20;
pub const RECOVERY_CODES: usize = 10;
/// Base32 characters per recovery code (80 bits), shown in groups of four.
const RECOVERY_CHARS: usize = 16;
pub const ISSUER: &str = "Omnia-Network";

/// RFC 4226 HOTP of `counter` with `digits` digits.
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC takes keys of any length");
    mac.update(&counter.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = u32::from_be_bytes([hash[offset] & 0x7f, hash[offset + 1], hash[offset + 2], hash[offset + 3]]);
    format!("{:0width$}", binary % 10u32.pow(digits), width = digits as usize)
}

pub fn step_at(unix_secs: u64) -> u64 {
    unix_secs / STEP_SECS
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The step `code` belongs to (within the drift window around `unix_secs`), if any. The caller
/// still has to refuse steps already used (replay).
pub fn matching_step(secret: &[u8], code: &str, unix_secs: u64) -> Option<u64> {
    let code = code.trim();
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current = step_at(unix_secs);
    let mut found = None;
    // every candidate is computed and compared in constant time, whichever matches
    for step in current.saturating_sub(DRIFT_STEPS)..=current + DRIFT_STEPS {
        if crate::passwords::constant_time_eq(hotp(secret, step, DIGITS).as_bytes(), code.as_bytes()) {
            found = Some(step);
        }
    }
    found
}

pub fn new_secret() -> Vec<u8> {
    let mut secret = vec![0u8; SECRET_BYTES];
    rand::thread_rng().fill_bytes(&mut secret);
    secret
}

/// RFC 4648 base32 without padding, as authenticator apps expect it.
pub fn base32(bytes: &[u8]) -> String {
    data_encoding::BASE32_NOPAD.encode(bytes)
}

pub fn from_base32(text: &str) -> Option<Vec<u8>> {
    let clean: String = text.chars().filter(|c| !c.is_whitespace() && *c != '=').collect::<String>().to_ascii_uppercase();
    data_encoding::BASE32_NOPAD.decode(clean.as_bytes()).ok()
}

/// `otpauth://totp/Omnia-Network:<user>?secret=...&issuer=Omnia-Network&algorithm=SHA1&digits=6&period=30`
pub fn otpauth_uri(username: &str, secret: &[u8]) -> String {
    use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
    let label = utf8_percent_encode(&format!("{ISSUER}:{username}"), NON_ALPHANUMERIC).to_string();
    let issuer = utf8_percent_encode(ISSUER, NON_ALPHANUMERIC).to_string();
    format!("otpauth://totp/{label}?secret={}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}", base32(secret))
}

/// The QR code of `text` as a standalone SVG document.
pub fn qr_svg(text: &str) -> Result<String, String> {
    use qrcode::render::svg;
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M).map_err(|e| e.to_string())?;
    Ok(code.render::<svg::Color>().min_dimensions(200, 200).quiet_zone(true).build())
}

/// Ten fresh recovery codes, `XXXX-XXXX-XXXX-XXXX` in base32 (80 random bits each).
pub fn new_recovery_codes() -> Vec<String> {
    (0..RECOVERY_CODES)
        .map(|_| {
            let mut bytes = [0u8; RECOVERY_CHARS * 5 / 8];
            rand::thread_rng().fill_bytes(&mut bytes);
            let plain = base32(&bytes);
            plain.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap_or_default()).collect::<Vec<_>>().join("-")
        })
        .collect()
}

/// Recovery codes are matched without dashes, spaces or case.
pub fn normalize_recovery_code(code: &str) -> String {
    code.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_uppercase()
}

/// Whether `code` has the shape of a recovery code (rather than a 6-digit TOTP code).
pub fn looks_like_recovery_code(code: &str) -> bool {
    normalize_recovery_code(code).len() == RECOVERY_CHARS
}

/// The stored form of a recovery code: SHA-256 hex of the normalised code. The codes carry 80
/// random bits, so a fast hash is enough (no password stretching needed).
pub fn recovery_code_hash(code: &str) -> String {
    hex::encode(Sha256::digest(normalize_recovery_code(code).as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc6238_sha1_test_vectors() {
        // RFC 6238 appendix B, SHA-1 column (8 digits)
        for (time, expected) in [
            (59u64, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ] {
            assert_eq!(hotp(RFC_SECRET, step_at(time), 8), expected, "T={time}");
        }
        // the 6-digit code is the last six digits
        assert_eq!(hotp(RFC_SECRET, step_at(59), 6), "287082");
    }

    #[test]
    fn rfc4226_hotp_test_vectors() {
        let expected = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"];
        for (counter, code) in expected.iter().enumerate() {
            assert_eq!(hotp(RFC_SECRET, counter as u64, 6), *code);
        }
    }

    #[test]
    fn codes_match_within_one_step_of_drift() {
        let now = 1_700_000_000;
        let step = step_at(now);
        for (offset, accepted) in [(-2i64, false), (-1, true), (0, true), (1, true), (2, false)] {
            let candidate = (step as i64 + offset) as u64;
            let code = hotp(RFC_SECRET, candidate, DIGITS);
            assert_eq!(matching_step(RFC_SECRET, &code, now), accepted.then_some(candidate), "offset {offset}");
        }
        assert_eq!(matching_step(RFC_SECRET, "12345", now), None);
        assert_eq!(matching_step(RFC_SECRET, "abcdef", now), None);
        assert_eq!(matching_step(RFC_SECRET, &format!(" {} ", hotp(RFC_SECRET, step, 6)), now), Some(step));
    }

    #[test]
    fn base32_round_trips_and_uri_is_scannable() {
        assert_eq!(base32(b"12345678901234567890"), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(from_base32("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap(), b"12345678901234567890");
        let uri = otpauth_uri("anna rossi", RFC_SECRET);
        assert!(uri.starts_with("otpauth://totp/Omnia%2DNetwork%3Aanna%20rossi?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Omnia%2DNetwork"), "{uri}");
        let svg = qr_svg(&uri).unwrap();
        assert!(svg.contains("<svg") && svg.contains("</svg>"));
        assert!(!svg.contains("<script"));
    }

    #[test]
    fn recovery_codes_are_unique_and_hash_without_formatting() {
        let codes = new_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODES);
        let unique: std::collections::HashSet<_> = codes.iter().collect();
        assert_eq!(unique.len(), RECOVERY_CODES);
        for code in &codes {
            assert_eq!(code.len(), 19, "{code}");
            assert!(looks_like_recovery_code(code));
            assert_eq!(recovery_code_hash(code), recovery_code_hash(&code.to_lowercase().replace('-', " ")));
        }
        assert!(!looks_like_recovery_code("123456"));
        assert_eq!(new_secret().len(), SECRET_BYTES);
    }
}
