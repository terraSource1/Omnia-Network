// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `POST /api/ai/ask` and `POST /api/ai/stream` of src/routers/ai_agent.py: the copilot's
//! answer (ai_copilot.rs) with a spoken summary, and the same answer streamed word by word as
//! Server-Sent Events (`meta`, one `token` per word, `done`), 12 ms apart as in Python.
//! Python's voice routes forward their transcripts to `/api/ai/ask` (COPILOT_URL).

use crate::ai_copilot::{execute, AskRequest};
use crate::ai_memory::record_turn;
use crate::context::AppContext;
use crate::py_compat::internal_server_error;
use crate::py_json;
use crate::security_routes::current_user;
use crate::validation::{optional, parse_body, required, Field, Kind};
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::Json;
use regex::Regex;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

const TOKEN_INTERVAL: Duration = Duration::from_millis(12);
const ASK_FIELDS: [Field; 4] = [
    required("query"),
    optional("context_device_ip"),
    required("lang").or("\"de\"").nullable(),
    required("is_voice").kind(Kind::Bool).or("false").nullable(),
];

static CODE_BLOCK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"```[\s\S]*?```").expect("valid pattern"));
static INLINE_CODE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"`([^`]+)`").expect("valid pattern"));
static BOLD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\*\*([^*]+)\*\*").expect("valid pattern"));
static ITALIC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\*([^*]+)\*").expect("valid pattern"));
static HEADING: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"#+\s*").expect("valid pattern"));
static ASTRAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\x{10000}-\x{10FFFF}]").expect("valid pattern"));
static BULLET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^[•\-\*]\s*").expect("valid pattern"));
static LINK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[([^\]]+)\]\([^)]+\)").expect("valid pattern"));

/// `str.splitlines()`: every line boundary Python knows.
fn split_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}') {
            lines.push(&text[start..i]);
            let mut end = i + c.len_utf8();
            if c == '\r' && chars.peek().is_some_and(|(_, n)| *n == '\n') {
                chars.next();
                end += 1;
            }
            start = end;
        }
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// `re.split(r'(?<=[.!?])\s+', text)`
fn split_sentences(text: &str) -> Vec<String> {
    let mut parts = vec![String::new()];
    let mut previous: Option<char> = None;
    let mut in_break = false;
    for c in text.chars() {
        if c.is_whitespace() && (in_break || matches!(previous, Some('.' | '!' | '?'))) {
            if !in_break {
                parts.push(String::new());
                in_break = true;
            }
        } else {
            in_break = false;
            parts.last_mut().expect("never empty").push(c);
        }
        previous = Some(c);
    }
    parts
}

/// `make_voice_spoken_summary`: one or two clean sentences for text-to-speech.
pub fn spoken_summary(answer: &str, title: &str, lang: &str) -> String {
    if answer.is_empty() {
        return match lang {
            "it" => "Pronto per il comando.",
            "en" => "Ready for command.",
            _ => "Bereit für Befehle.",
        }
        .into();
    }
    let cleaned = CODE_BLOCK.replace_all(answer, "");
    let cleaned = INLINE_CODE.replace_all(&cleaned, "$1");
    let cleaned = BOLD.replace_all(&cleaned, "$1");
    let cleaned = ITALIC.replace_all(&cleaned, "$1");
    let cleaned = HEADING.replace_all(&cleaned, "");
    let cleaned = ASTRAL.replace_all(&cleaned, "");
    let cleaned = BULLET.replace_all(&cleaned, "").to_string();
    let lines: Vec<&str> = split_lines(&cleaned)
        .into_iter()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('|') && !l.starts_with('(') && !l.starts_with('💡') && !l.starts_with('•'))
        .collect();
    let text = lines.iter().take(3).copied().collect::<Vec<_>>().join(" ");
    let text = LINK.replace_all(&text, "$1").to_string();
    let sentences: Vec<String> = split_sentences(&text).into_iter().map(|s| s.trim().to_string()).filter(|s| s.chars().count() > 3).collect();
    let speech = if !sentences.is_empty() {
        sentences.iter().take(2).cloned().collect::<Vec<_>>().join(" ")
    } else if !title.is_empty() {
        title.to_string()
    } else {
        text.chars().take(120).collect()
    };
    speech.trim().to_string()
}

fn parse_request(body: &Bytes) -> Result<AskRequest, Response> {
    let p = parse_body(body, &ASK_FIELDS)?;
    Ok(AskRequest {
        query: p["query"].as_str().unwrap_or_default().to_string(),
        context_device_ip: p["context_device_ip"].as_str().map(str::to_string),
        lang: p["lang"].as_str().map(str::to_string),
    })
}

fn text_of(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

pub async fn ask(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let req = match parse_request(&body) {
        Ok(req) => req,
        Err(response) => return response,
    };
    let operator = current_user(&ctx, peer, &headers, "/api/ai/ask").await;
    let Ok(mut res) = execute(&ctx, &req, &operator).await else {
        return internal_server_error();
    };
    if res.get("spoken_response").is_none() {
        let lang = req.lang.as_deref().filter(|l| !l.is_empty()).unwrap_or("de");
        res["spoken_response"] = json!(spoken_summary(text_of(&res["answer"]), text_of(&res["title"]), lang));
    }
    record_turn(&res["action_target"], &res["suggested_action"]);
    Json(res).into_response()
}

fn event(value: &Value) -> String {
    format!("data: {}\n\n", py_json::dumps(value))
}

pub async fn stream(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let req = match parse_request(&body) {
        Ok(req) => req,
        Err(response) => return response,
    };
    let operator = current_user(&ctx, peer, &headers, "/api/ai/stream").await;
    let Ok(base) = execute(&ctx, &req, &operator).await else {
        return internal_server_error();
    };
    let lang = req.lang.filter(|l| !l.is_empty()).unwrap_or_else(|| "it".into());
    let (mut writer, reader) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let field = |key: &str| base.get(key).cloned().unwrap_or(Value::Null);
        let title = base.get("title").cloned().unwrap_or_else(|| json!("🤖 Omnia Copilot"));
        let (action, target, label) = (field("suggested_action"), field("action_target"), field("action_label"));
        let meta = json!({
            "type": "meta", "title": title, "action": action, "action_target": target, "action_label": label,
            "spoken_response": field("spoken_response"),
        });
        if writer.write_all(event(&meta).as_bytes()).await.is_err() {
            return;
        }
        let words: Vec<&str> = text_of(&base["answer"]).split(' ').collect();
        let mut full_text = String::new();
        for (i, word) in words.iter().enumerate() {
            let token = if i + 1 < words.len() { format!("{word} ") } else { word.to_string() };
            full_text.push_str(&token);
            if writer.write_all(event(&json!({ "type": "token", "token": token })).as_bytes()).await.is_err() {
                return;
            }
            tokio::time::sleep(TOKEN_INTERVAL).await;
        }
        let spoken = match base.get("spoken_response").filter(|s| crate::py_compat::truthy(s)) {
            Some(s) => s.clone(),
            None => json!(spoken_summary(&full_text, text_of(&title), &lang)),
        };
        let done = json!({
            "type": "done", "full_text": full_text, "spoken_response": spoken, "action": action, "action_target": target, "action_label": label,
        });
        let _ = writer.write_all(event(&done).as_bytes()).await;
    });
    let body = Body::from_stream(tokio_util::io::ReaderStream::new(reader));
    ([(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")], body).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_keeps_two_clean_sentences() {
        let answer = "### 🛡️ Titolo\n\n**Ordine eseguito.** Seconda frase qui! Terza frase.\n• punto\n💡 nota";
        assert_eq!(spoken_summary(answer, "x", "it"), "\u{fe0f} Titolo Ordine eseguito. Seconda frase qui!");
        assert_eq!(spoken_summary("", "x", "en"), "Ready for command.");
        assert_eq!(spoken_summary("| a | b |", "Titolo", "it"), "Titolo");
    }

    #[test]
    fn sentences_split_after_punctuation() {
        assert_eq!(split_sentences("Uno. Due!  Tre? quattro"), vec!["Uno.", "Due!", "Tre?", "quattro"]);
        assert_eq!(split_sentences("a.b c"), vec!["a.b c"]);
    }
}
