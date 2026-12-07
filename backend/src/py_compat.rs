// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Small Python behaviours the ported routes reproduce: `round()`, `csv.writer`
//! (QUOTE_MINIMAL), `repr()` of floats and bytes, `datetime.isoformat()`, the input
//! validators of src/core/security.py, and FastAPI's plain-text 500 for unhandled exceptions.

use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use regex::Regex;
use std::net::Ipv4Addr;
use std::sync::LazyLock;

static IPV4: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$").unwrap()
});
static MAC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$").unwrap());

/// `round(x, digits)`: correctly rounded on the exact binary value, as Python does.
pub fn round(x: f64, digits: usize) -> f64 {
    format!("{x:.digits$}").parse().unwrap_or(x)
}

/// `validate_ipv4`: dotted quad without leading zeros beyond three digits, not multicast.
pub fn validate_ipv4(ip: &str) -> bool {
    let ip = ip.trim();
    IPV4.is_match(ip) && ip.parse::<Ipv4Addr>().map(|a| !a.is_multicast()).unwrap_or(false)
}

/// `validate_mac`
pub fn validate_mac(mac: &str) -> bool {
    MAC.is_match(mac.trim())
}

/// A plain number (`-5`, `+3.2`, `1e-05`) or a lone sign: a spreadsheet reads it as data, never
/// as a formula.
static PLAIN_NUMBER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[+-]?(\d+(\.\d+)?([eE][+-]?\d+)?)?$").unwrap());

/// The cell as a spreadsheet will show it: text, never a formula. A value that starts with `=`,
/// `+`, `-`, `@`, a tab or a carriage return gets a leading `'`, so `=HYPERLINK(...)` typed as a
/// device or supplier name stays text; plain numbers stay numbers (security test 2026-11-17, B20).
pub fn safe_cell(value: &str) -> std::borrow::Cow<'_, str> {
    match value.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') if !PLAIN_NUMBER.is_match(value) => format!("'{value}").into(),
        _ => value.into(),
    }
}

/// One `csv.writer` row with QUOTE_MINIMAL, terminated by "\r\n". Every cell goes through
/// [`safe_cell`] first: all CSV exports are formula-safe.
pub fn csv_row(fields: &[String], delimiter: char) -> String {
    let quote = |f: &String| {
        let f = safe_cell(f);
        if f.contains(delimiter) || f.contains('"') || f.contains('\r') || f.contains('\n') {
            format!("\"{}\"", f.replace('"', "\"\""))
        } else {
            f.into_owned()
        }
    };
    let mut row = if fields.len() == 1 && fields[0].is_empty() {
        "\"\"".to_string()
    } else {
        fields.iter().map(quote).collect::<Vec<_>>().join(&delimiter.to_string())
    };
    row.push_str("\r\n");
    row
}

/// `repr(x)` / `str(x)` of a float: shortest round-trip digits, exponent below 1e-4 and from 1e16.
pub fn float_repr(x: f64) -> String {
    if x.is_nan() {
        return "nan".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "inf".into() } else { "-inf".into() };
    }
    let scientific = format!("{x:e}");
    let (mantissa, exponent) = scientific.split_once('e').expect("{:e} always has an exponent");
    let exponent: i32 = exponent.parse().expect("integer exponent");
    let sign = if mantissa.starts_with('-') { "-" } else { "" };
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    if (-4..16).contains(&exponent) {
        if exponent >= 0 {
            let int_len = exponent as usize + 1;
            let padded = format!("{digits:0<int_len$}");
            let (int_part, frac) = padded.split_at(int_len);
            format!("{sign}{int_part}.{}", if frac.is_empty() { "0" } else { frac })
        } else {
            format!("{sign}0.{}{digits}", "0".repeat((-exponent - 1) as usize))
        }
    } else {
        let (first, rest) = digits.split_at(1);
        let fraction = if rest.is_empty() { String::new() } else { format!(".{rest}") };
        let exp_sign = if exponent < 0 { '-' } else { '+' };
        format!("{sign}{first}{fraction}e{exp_sign}{:02}", exponent.abs())
    }
}

/// `repr(b)` / `str(b)` of a bytes object: b'...' with \\xhh escapes.
pub fn bytes_repr(bytes: &[u8]) -> String {
    let quote = if bytes.contains(&b'\'') && !bytes.contains(&b'"') { '"' } else { '\'' };
    let mut out = format!("b{quote}");
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            _ if b as char == quote => {
                out.push('\\');
                out.push(quote);
            }
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push(quote);
    out
}

/// `datetime.isoformat()` of a naive datetime: microseconds only when non-zero.
pub fn isoformat(t: chrono::NaiveDateTime) -> String {
    use chrono::Timelike;
    if t.nanosecond() / 1000 == 0 {
        t.format("%Y-%m-%dT%H:%M:%S").to_string()
    } else {
        t.format("%Y-%m-%dT%H:%M:%S%.6f").to_string()
    }
}

/// Python's f-string of a JSON value: strings as they are, None for null.
pub fn py_str(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "None".into(),
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// `str(x)` of a JSON-decoded Python value: None/True/False, floats as `repr`, and
/// containers as their `repr`.
pub fn py_display(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => s.clone(),
        other => py_repr(other),
    }
}

pub fn py_repr(value: &serde_json::Value) -> String {
    use serde_json::Value;
    let string_repr = |s: &str| {
        let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
        let mut out = String::from(quote);
        for c in s.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                _ if c == quote => {
                    out.push('\\');
                    out.push(c);
                }
                _ => out.push(c),
            }
        }
        out.push(quote);
        out
    };
    match value {
        Value::Null => "None".into(),
        Value::Bool(b) => (if *b { "True" } else { "False" }).into(),
        Value::Number(n) => match n.as_f64() {
            Some(f) if n.is_f64() => float_repr(f),
            _ => n.to_string(),
        },
        Value::String(s) => string_repr(s),
        Value::Array(items) => format!("[{}]", items.iter().map(py_repr).collect::<Vec<_>>().join(", ")),
        Value::Object(map) => format!("{{{}}}", map.iter().map(|(k, v)| format!("{}: {}", string_repr(k), py_repr(v))).collect::<Vec<_>>().join(", ")),
    }
}

/// Python's truthiness of a JSON value.
pub fn truthy(value: &serde_json::Value) -> bool {
    use serde_json::Value;
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// What FastAPI sends when a route raises an exception it does not handle.
pub fn internal_server_error() -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], "Internal Server Error").into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn py_display_matches_str() {
        use serde_json::json;
        assert_eq!(py_display(&json!("a'b")), "a'b");
        assert_eq!(py_display(&json!(null)), "None");
        assert_eq!(py_display(&json!(true)), "True");
        assert_eq!(py_display(&json!(3600)), "3600");
        assert_eq!(py_display(&json!(1e20)), "1e+20");
        assert_eq!(py_display(&json!(["x", 1.5, false, {"k": "it's"}])), r#"['x', 1.5, False, {'k': "it's"}]"#);
    }

    #[test]
    fn round_matches_python() {
        // round(2.675, 2) == 2.67 and round(83.25, 1) == 83.2 in Python (binary value / ties to even)
        assert_eq!(round(2.675, 2), 2.67);
        assert_eq!(round(83.25, 1), 83.2);
        assert_eq!(round(83.35, 1), 83.3);
        assert_eq!(round(1.5, 0), 2.0);
    }

    #[test]
    fn validators_match_security_py() {
        assert!(validate_ipv4("192.168.50.100") && validate_ipv4(" 10.0.0.1 "));
        assert!(!validate_ipv4("224.0.0.1") && !validate_ipv4("256.1.1.1") && !validate_ipv4("1.2.3"));
        assert!(validate_mac("aa:bb:cc:dd:ee:ff") && validate_mac("AA-BB-CC-DD-EE-FF"));
        assert!(!validate_mac("AABBCCDDEEFF"));
    }

    #[test]
    fn csv_quotes_like_python() {
        let row = csv_row(&["1".into(), "a;b".into(), "say \"hi\"".into(), "".into()], ';');
        assert_eq!(row, "1;\"a;b\";\"say \"\"hi\"\"\";\r\n");
        assert_eq!(csv_row(&["".into()], ';'), "\"\"\r\n");
    }

    #[test]
    fn csv_cells_never_become_formulas() {
        for bad in ["=1+1", "+1+cmd|' /C calc'!A0", "-2+3", "@SUM(A1)", "\tx", "\r=x", "=HYPERLINK(\"http://x\")", "-cmd"] {
            assert!(safe_cell(bad).starts_with('\''), "{bad:?}");
        }
        for kept in ["ACME s.r.l.", "", "2026-11-05", "-65", "+3.2", "1e-05", "-", "a=b", "'=x"] {
            assert_eq!(safe_cell(kept), kept, "{kept:?}");
        }
        let row = csv_row(&["=1+1".into(), "@x;y".into(), "-5".into()], ';');
        assert_eq!(row, "'=1+1;\"'@x;y\";-5\r\n");
    }

    #[test]
    fn reprs_match_python() {
        // repr() of these floats in Python 3.12
        for (x, expected) in [(1.0, "1.0"), (0.1, "0.1"), (-2.5, "-2.5"), (1e16, "1e+16"), (1.5e16, "1.5e+16"),
                              (1e15, "1000000000000000.0"), (0.0001, "0.0001"), (1e-5, "1e-05"), (123.456, "123.456")] {
            assert_eq!(float_repr(x), expected);
        }
        assert_eq!(bytes_repr(b"\x00\xffa'\n"), "b\"\\x00\\xffa'\\n\"");
        assert_eq!(bytes_repr(b"a\"'\\"), "b'a\"\\'\\\\'");
    }
}
