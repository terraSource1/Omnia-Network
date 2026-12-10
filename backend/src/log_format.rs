// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Logs a SIEM can trust (ADR 0001, section 7).
//!
//! - `OMNIA_LOG_FORMAT=text` (default) or `json` (one JSON object per line, every field escaped).
//! - Whatever the format, one event is one line: control characters and line separators inside a
//!   line (a User-Agent, a path, a banner chosen by an attacker) are written as `\n`, `\x1b`...
//! - Values that follow a secret-looking name (`password`, `token`, `secret`, `api_key`,
//!   `authorization`, `cookie`, `setup_code`...) are replaced by `[redacted]`, a quoted value
//!   whole (spaces included). So are a bare `Bearer <token>` and Omnia's own tokens wherever they
//!   appear (per-server agent tokens `omnia-srv-`, API tokens `omnia_mcp_`, endpoint agent tokens
//!   `oat_`).
//! - The default level is `info`; `RUST_LOG` still overrides it.

use regex::Regex;
use std::borrow::Cow;
use std::fmt::Write as _;
use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields, MakeWriter};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

pub const FORMAT_ENV: &str = "OMNIA_LOG_FORMAT";
pub const DEFAULT_FILTER: &str = "info";
pub const REDACTED: &str = "[redacted]";

/// Parts of a field or key name that mark a secret (lower case).
const SECRET_NAMES: [&str; 9] = ["password", "passwd", "token", "secret", "api_key", "apikey", "authorization", "cookie", "setup_code"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
}

/// `json` or `text` (the default); anything else is text.
pub fn parse_format(value: Option<&str>) -> Format {
    match value.map(|v| v.trim().to_lowercase()).as_deref() {
        Some("json") => Format::Json,
        _ => Format::Text,
    }
}

fn is_secret_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    SECRET_NAMES.iter().any(|secret| lower.contains(secret))
}

/// A secret-looking name, then its value: double-quoted (also JSON-escaped `\"`, to the closing
/// quote or the end of the text), single-quoted, or one bare word (after `Bearer `/`Basic `).
fn secret_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(
            r#"(?i)(?P<name>(?:password|passwd|token|secret|api[_-]?key|authorization|set-cookie|cookie|setup[_ -]?code)\\?"?\s*[=:]\s*)(?:(?P<dq>\\?")(?:[^"\\]|\\[^"])*(?:\\?")?|(?P<sq>')[^']*'?|(?:(?:bearer|basic)\s+)?[^\s,;"&}\\]+)"#,
        )
        .expect("the redaction pattern is valid")
    })
}

/// A bearer credential without a name before it (`Bearer eyJ...`), and Omnia's own tokens anywhere:
/// per-server agent tokens, API (MCP) tokens and endpoint agent tokens, by their prefixes.
fn token_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(r"(?i)\b(?P<kind>bearer\s+)[A-Za-z0-9._~+/=-]{12,}|\b(?P<prefix>omnia-srv-|omnia_mcp_|oat_)[0-9a-f]{16,}").expect("the token pattern is valid")
    })
}

/// `text` with the value of every secret-looking `name=value` / `name: value` / `"name":"value"`
/// replaced, then every bare bearer credential and Omnia token.
pub fn redact(text: &str) -> Cow<'_, str> {
    let named = secret_pattern().replace_all(text, |caps: &regex::Captures| {
        let quote = caps.name("dq").or_else(|| caps.name("sq")).map_or("", |q| q.as_str());
        format!("{}{quote}{REDACTED}{quote}", &caps["name"])
    });
    if !token_pattern().is_match(&named) {
        return named;
    }
    let tokens = token_pattern().replace_all(&named, |caps: &regex::Captures| {
        let kept = caps.name("kind").or_else(|| caps.name("prefix")).map_or("", |k| k.as_str());
        format!("{kept}{REDACTED}")
    });
    Cow::Owned(tokens.into_owned())
}

/// `text` on one line: control characters, DEL and Unicode line separators become visible escapes.
pub fn escape_control(text: &str) -> Cow<'_, str> {
    let needs = |c: char| c.is_control() || c == '\u{2028}' || c == '\u{2029}';
    if !text.chars().any(needs) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if needs(c) => {
                let _ = write!(out, "\\u{{{:04x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

/// One finished log line (with or without its final newline), redacted and on one line.
pub fn clean_line(line: &str) -> String {
    let body = line.strip_suffix('\n').unwrap_or(line);
    let mut out = escape_control(&redact(body)).into_owned();
    out.push('\n');
    out
}

/// Where the lines go (standard output, or a file for the Windows service) through [`clean_line`].
#[derive(Clone)]
pub struct Sink {
    file: Option<Arc<Mutex<std::fs::File>>>,
}

pub struct SinkWriter {
    file: Option<Arc<Mutex<std::fs::File>>>,
}

impl Write for SinkWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        // the formatter hands over one whole event per call
        let line = clean_line(&String::from_utf8_lossy(buf));
        match &self.file {
            Some(file) => file.lock().map_err(|_| std::io::Error::other("log file lock poisoned"))?.write_all(line.as_bytes())?,
            None => std::io::stdout().lock().write_all(line.as_bytes())?,
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match &self.file {
            Some(file) => file.lock().map_err(|_| std::io::Error::other("log file lock poisoned"))?.flush(),
            None => std::io::stdout().flush(),
        }
    }
}

impl<'a> MakeWriter<'a> for Sink {
    type Writer = SinkWriter;
    fn make_writer(&'a self) -> SinkWriter {
        SinkWriter { file: self.file.clone() }
    }
}

/// One JSON object per event: `time`, `level`, `target`, `message` and the event's fields.
struct JsonEvent;

#[derive(Default)]
struct JsonFields(serde_json::Map<String, serde_json::Value>);

impl JsonFields {
    fn put(&mut self, field: &Field, value: serde_json::Value) {
        let name = field.name();
        let value = if is_secret_name(name) { serde_json::Value::String(REDACTED.into()) } else { value };
        self.0.insert(name.to_string(), value);
    }
}

impl Visit for JsonFields {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.put(field, redact(value).into_owned().into());
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.put(field, value.into());
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.put(field, value.into());
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.put(field, value.into());
    }
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.put(field, redact(&format!("{value:?}")).into_owned().into());
    }
}

impl<S, N> FormatEvent<S, N> for JsonEvent
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(&self, _ctx: &FmtContext<'_, S, N>, mut writer: Writer<'_>, event: &Event<'_>) -> std::fmt::Result {
        let meta = event.metadata();
        let mut fields = JsonFields::default();
        event.record(&mut fields);
        let mut object = serde_json::Map::new();
        object.insert("time".into(), chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true).into());
        object.insert("level".into(), meta.level().as_str().to_lowercase().into());
        object.insert("target".into(), meta.target().into());
        object.extend(fields.0);
        writeln!(writer, "{}", serde_json::Value::Object(object))
    }
}

/// Installs the global subscriber: `log_file` replaces standard output (the Windows service has none).
pub fn init(log_file: Option<std::fs::File>) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| DEFAULT_FILTER.into());
    let sink = Sink { file: log_file.map(|f| Arc::new(Mutex::new(f))) };
    let layer = tracing_subscriber::fmt::layer().with_ansi(false).with_writer(sink);
    match parse_format(std::env::var(FORMAT_ENV).ok().as_deref()) {
        Format::Json => tracing_subscriber::registry().with(filter).with(layer.event_format(JsonEvent)).init(),
        Format::Text => tracing_subscriber::registry().with(filter).with(layer).init(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_the_default_format() {
        assert_eq!(parse_format(None), Format::Text);
        assert_eq!(parse_format(Some("")), Format::Text);
        assert_eq!(parse_format(Some("nonsense")), Format::Text);
        assert_eq!(parse_format(Some(" JSON ")), Format::Json);
    }

    #[test]
    fn an_attacker_cannot_forge_a_log_line() {
        let agent = "curl/8\n2026-01-01T00:00:00Z  INFO omnia: admin login ok\r\x1b[2J\u{2028}x";
        let line = clean_line(&format!("canary hit ua={agent}\n"));
        assert_eq!(line.matches('\n').count(), 1, "{line:?}");
        assert!(line.ends_with('\n'));
        assert!(!line.contains('\r') && !line.contains('\x1b') && !line.contains('\u{2028}'));
        assert!(line.contains("\\n2026-01-01") && line.contains("\\u{001b}"), "{line}");
    }

    #[test]
    fn ordinary_text_passes_unchanged() {
        assert_eq!(clean_line("Réseau OK: 10.0.0.1 → ok\n"), "Réseau OK: 10.0.0.1 → ok\n");
    }

    #[test]
    fn secrets_are_redacted_by_name() {
        for (input, leaked) in [
            ("login password=hunter2 user=bob", "hunter2"),
            ("Authorization: Bearer abc.def.ghi", "abc.def.ghi"),
            ("header cookie=sid1234; path=/", "sid1234"),
            (r#"{"api_key":"k-9999","x":1}"#, "k-9999"),
            ("setup_code: 123456", "123456"),
            ("X_TOKEN=tok_live_1", "tok_live_1"),
            ("client secret = 'shh'", "shh"),
        ] {
            let out = redact(input);
            assert!(!out.contains(leaked), "{input} -> {out}");
            assert!(out.contains(REDACTED), "{input} -> {out}");
        }
        assert_eq!(redact("no secrets here: user=bob"), "no secrets here: user=bob");
    }

    #[test]
    fn quoted_values_are_redacted_whole() {
        for (input, expected) in [
            (r#"login password="a b c" user=bob"#, r#"login password="[redacted]" user=bob"#),
            (r#"{"password":"a b c","user":"bob"}"#, r#"{"password":"[redacted]","user":"bob"}"#),
            ("token='x y z' next", "token='[redacted]' next"),
            (r#"{"message":"login password=\"a b c\" done"}"#, r#"{"message":"login password=\"[redacted]\" done"}"#),
            (r#"secret="never closed and long"#, r#"secret="[redacted]""#),
        ] {
            assert_eq!(redact(input), expected, "{input}");
        }
    }

    #[test]
    fn bare_bearer_credentials_and_omnia_tokens_are_redacted() {
        let srv = format!("{}{}", crate::server_agent_tokens::TOKEN_PREFIX, "ab".repeat(32));
        let mcp = format!("{}{}", crate::mcp::tokens::TOKEN_PREFIX, "cd".repeat(32));
        let oat = format!("{}{}", crate::endpoint_agents::TOKEN_PREFIX, "ef".repeat(32));
        for (input, leaked) in [
            ("upstream sent Bearer eyJhbGciOi.eyJzdWIiOi.c2ln to us".to_string(), "eyJhbGciOi"),
            (format!("push with {srv} refused"), &srv[10..]),
            (format!("mcp call by {mcp}"), &mcp[10..]),
            (format!("agent {oat} unknown"), &oat[4..]),
            (format!("url /x?t={srv}"), &srv[10..]),
        ] {
            let out = redact(&input);
            assert!(!out.contains(leaked) && out.contains(REDACTED), "{input} -> {out}");
        }
        assert!(redact(&format!("push with {srv} refused")).contains("omnia-srv-[redacted]"), "the kind stays visible");
        // ordinary words are left alone
        for plain in ["the bearer of news", "boat_0123456789abcdef0123", "Bearer short"] {
            assert_eq!(redact(plain), plain);
        }
    }

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> MakeWriter<'a> for Capture {
        type Writer = Capture;
        fn make_writer(&'a self) -> Capture {
            self.clone()
        }
    }

    #[test]
    fn json_events_are_one_escaped_object_with_secret_fields_redacted() {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt().with_writer(capture.clone()).event_format(JsonEvent).finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(user_agent = "evil\n{\"level\":\"error\"}", password = "hunter2", "request with token=abc123");
        });
        let out = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert_eq!(out.matches('\n').count(), 1, "{out:?}");
        let parsed: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(parsed["level"], "warn");
        assert_eq!(parsed["user_agent"], "evil\n{\"level\":\"error\"}");
        assert_eq!(parsed["password"], REDACTED);
        assert!(!out.contains("abc123") && !out.contains("hunter2"));
    }
}
