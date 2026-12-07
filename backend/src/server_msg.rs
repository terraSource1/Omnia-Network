// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! User-facing server texts as translatable codes.
//!
//! The backend used to build its user-facing texts in Italian or German only (`l.pick(de, it)`),
//! and stored some of them in the database (threat details), so an English, French or Spanish
//! user read Italian or German. A `Msg` is the language-neutral form of such a text: a code and
//! its parameters, serialised as `{"code": "...", "params": {...}}`. The frontend renders it with
//! `serverText(msg, fallback)` (frontend/js/i18n.js) as `t('server_msg.' + code, params)`, in the
//! user's language.
//!
//! Rules:
//! - Answers keep the old text field unchanged (`message`, `detail`, `details`, `logs`...) and
//!   add the `Msg` next to it (`msg`, `detail_msg`, `details_msg`, `logs_msg`...), so screens that
//!   do not know the new field keep working.
//! - A parameter is data (an address, a path, a count) or a nested `Msg` (rendered first, in the
//!   same language). The rendered text is plain text: callers escape it as they escaped the old one.
//! - Every code is a string literal in its `Msg::new` call: `backend/tests/server_msg_locales.rs`
//!   scans the source for them and checks that `server_msg.<code>` exists in all five locales.
//! - Server log lines (`tracing::...`) stay English and are not codes.

use serde::Serialize;
use serde_json::{Map, Value};

/// A user-facing text as a code plus its parameters.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Msg {
    pub code: &'static str,
    pub params: Map<String, Value>,
}

impl Msg {
    pub fn new(code: &'static str) -> Self {
        Self { code, params: Map::new() }
    }

    /// The same message with one more parameter.
    pub fn with(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.params.insert(name.to_string(), value.into());
        self
    }

    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// The JSON text stored in a database column.
    pub fn to_json(&self) -> String {
        self.to_value().to_string()
    }
}

impl From<Msg> for Value {
    fn from(msg: Msg) -> Self {
        msg.to_value()
    }
}

impl From<&Msg> for Value {
    fn from(msg: &Msg) -> Self {
        msg.to_value()
    }
}

/// A stored message (JSON text of a column) back as JSON; `null` for old rows without one.
pub fn from_column(raw: Option<&str>) -> Value {
    raw.and_then(|text| serde_json::from_str::<Value>(text).ok()).filter(|v| v.get("code").is_some_and(Value::is_string)).unwrap_or(Value::Null)
}

/// The lines of a scan console: the old text of each line, and next to it its `Msg` (or `null`
/// for a line with no words to translate, such as command output). Answers send both, as
/// `logs` and `logs_msg`, index by index.
#[derive(Debug, Default, Clone)]
pub struct Logs {
    lines: Vec<String>,
    msgs: Vec<Value>,
}

impl Logs {
    pub fn new() -> Self {
        Self::default()
    }

    /// A line with words to translate.
    pub fn push(&mut self, line: String, msg: Msg) {
        self.lines.push(line);
        self.msgs.push(msg.to_value());
    }

    /// A line shown as it is in every language.
    pub fn raw(&mut self, line: String) {
        self.lines.push(line);
        self.msgs.push(Value::Null);
    }

    /// The lines of another console (`logs` and `logs_msg` of an answer), appended in order.
    pub fn extend_from(&mut self, answer: &Value) {
        let msgs = answer["logs_msg"].as_array();
        for (i, line) in answer["logs"].as_array().into_iter().flatten().enumerate() {
            if let Some(text) = line.as_str() {
                self.lines.push(text.to_string());
                self.msgs.push(msgs.and_then(|m| m.get(i)).cloned().unwrap_or(Value::Null));
            }
        }
    }

    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    pub fn msgs(&self) -> &[Value] {
        &self.msgs
    }

    pub fn into_lines(self) -> Vec<String> {
        self.lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn serialises_as_code_and_params() {
        let msg = Msg::new("scan.dir_done").with("files", 3).with("threats", 0);
        assert_eq!(msg.to_value(), json!({ "code": "scan.dir_done", "params": { "files": 3, "threats": 0 } }));
        assert_eq!(Msg::new("url_audit.hidden").to_value(), json!({ "code": "url_audit.hidden", "params": {} }));
    }

    #[test]
    fn nests_a_message_as_a_parameter() {
        let inner = Msg::new("url_audit.target_host").with("ip", "10.0.0.1");
        let outer = Msg::new("threat.cti_match").with("details", inner);
        assert_eq!(outer.to_value()["params"]["details"], json!({ "code": "url_audit.target_host", "params": { "ip": "10.0.0.1" } }));
    }

    #[test]
    fn stored_messages_come_back_and_old_rows_stay_null() {
        let msg = Msg::new("threat.brute_force").with("service", "ssh");
        assert_eq!(from_column(Some(&msg.to_json())), msg.to_value());
        assert_eq!(from_column(None), Value::Null);
        assert_eq!(from_column(Some("not json")), Value::Null);
        assert_eq!(from_column(Some("{\"x\":1}")), Value::Null);
    }

    #[test]
    fn logs_keep_lines_and_messages_index_by_index() {
        let mut logs = Logs::new();
        logs.push("[A] Avvio".into(), Msg::new("url_audit.hidden"));
        logs.raw("$ uname -a".into());
        assert_eq!(logs.lines(), ["[A] Avvio", "$ uname -a"]);
        assert_eq!(logs.msgs(), [json!({ "code": "url_audit.hidden", "params": {} }), Value::Null]);

        let mut all = Logs::new();
        all.extend_from(&json!({ "logs": logs.lines(), "logs_msg": logs.msgs() }));
        all.extend_from(&json!({ "logs": ["old"] }));
        assert_eq!(all.lines().len(), 3);
        assert_eq!(all.msgs()[2], Value::Null);
    }
}
