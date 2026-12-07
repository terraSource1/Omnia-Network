// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `json.dumps` with Python's defaults (", " and ": " separators, `ensure_ascii=True`, float repr),
//! for values stored in the database, so Rust writes the same bytes Python does.

use serde::Serialize;
use serde_json::ser::Formatter;
use std::io::{self, Write};

struct PythonFormatter;

impl Formatter for PythonFormatter {
    fn write_f64<W: ?Sized + Write>(&mut self, writer: &mut W, value: f64) -> io::Result<()> {
        writer.write_all(crate::py_compat::float_repr(value).as_bytes())
    }

    fn begin_array_value<W: ?Sized + Write>(&mut self, writer: &mut W, first: bool) -> io::Result<()> {
        if first { Ok(()) } else { writer.write_all(b", ") }
    }

    fn begin_object_key<W: ?Sized + Write>(&mut self, writer: &mut W, first: bool) -> io::Result<()> {
        if first { Ok(()) } else { writer.write_all(b", ") }
    }

    fn begin_object_value<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b": ")
    }

    fn write_string_fragment<W: ?Sized + Write>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()> {
        for c in fragment.chars() {
            if c.is_ascii() {
                writer.write_all(&[c as u8])?;
            } else {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    write!(writer, "\\u{unit:04x}")?;
                }
            }
        }
        Ok(())
    }
}

/// `json.dumps(value, indent=2)`: newlines and two-space indentation, ASCII only.
pub fn dumps_indent<T: Serialize>(value: &T) -> String {
    let compact = dumps(&serde_json::to_value(value).expect("JSON values always serialize"));
    let parsed: serde_json::Value = serde_json::from_str(&compact).expect("valid JSON");
    let mut out = Vec::new();
    let mut serializer = serde_json::Serializer::with_formatter(&mut out, PrettyAscii(serde_json::ser::PrettyFormatter::with_indent(b"  ")));
    parsed.serialize(&mut serializer).expect("JSON values always serialize");
    String::from_utf8(out).expect("output is ASCII")
}

/// serde's pretty printer with Python's `ensure_ascii` escaping.
struct PrettyAscii<'a>(serde_json::ser::PrettyFormatter<'a>);

impl Formatter for PrettyAscii<'_> {
    fn begin_array<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> { self.0.begin_array(w) }
    fn end_array<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> { self.0.end_array(w) }
    fn begin_array_value<W: ?Sized + Write>(&mut self, w: &mut W, first: bool) -> io::Result<()> { self.0.begin_array_value(w, first) }
    fn end_array_value<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> { self.0.end_array_value(w) }
    fn begin_object<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> { self.0.begin_object(w) }
    fn end_object<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> { self.0.end_object(w) }
    fn begin_object_key<W: ?Sized + Write>(&mut self, w: &mut W, first: bool) -> io::Result<()> { self.0.begin_object_key(w, first) }
    fn begin_object_value<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> { self.0.begin_object_value(w) }
    fn end_object_value<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> { self.0.end_object_value(w) }
    fn write_string_fragment<W: ?Sized + Write>(&mut self, w: &mut W, fragment: &str) -> io::Result<()> {
        PythonFormatter.write_string_fragment(w, fragment)
    }
    fn write_f64<W: ?Sized + Write>(&mut self, w: &mut W, value: f64) -> io::Result<()> {
        PythonFormatter.write_f64(w, value)
    }
}

pub fn dumps<T: Serialize>(value: &T) -> String {
    let mut out = Vec::new();
    let mut serializer = serde_json::Serializer::with_formatter(&mut out, PythonFormatter);
    value.serialize(&mut serializer).expect("JSON values always serialize");
    String::from_utf8(out).expect("output is ASCII")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn matches_python_json_dumps() {
        // json.dumps({"a": [1, "Città", "😀"], "b": None, "c": True})
        assert_eq!(
            dumps(&json!({"a": [1, "Città", "😀"], "b": null, "c": true})),
            "{\"a\": [1, \"Citt\\u00e0\", \"\\ud83d\\ude00\"], \"b\": null, \"c\": true}"
        );
        assert_eq!(dumps(&json!([])), "[]");
        // json.dumps({"a": [1, {}], "b": "è", "c": []}, indent=2)
        assert_eq!(dumps_indent(&json!({"a": [1, {}], "b": "è", "c": []})), "{\n  \"a\": [\n    1,\n    {}\n  ],\n  \"b\": \"\\u00e8\",\n  \"c\": []\n}");
        assert_eq!(dumps(&json!("quote\" back\\")), r#""quote\" back\\""#);
        // json.dumps([1e16, 1.5, 1e-05]) and with indent=2
        assert_eq!(dumps(&json!([1e16, 1.5, 1e-5])), "[1e+16, 1.5, 1e-05]");
        assert_eq!(dumps_indent(&json!([1e16])), "[\n  1e+16\n]");
        // the indented form re-parses the compact one: the float must survive exactly
        assert_eq!(dumps_indent(&json!([1793262103.2216995])), "[\n  1793262103.2216995\n]");
    }
}
