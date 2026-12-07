// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Request checks that answer like FastAPI/Pydantic v2 in lax mode: HTTP 422 with a
//! `detail` list whose `type` and `loc` match the Python models, and the validated
//! model (coerced values, defaults filled in) like `model_dump()`.

use axum::body::Bytes;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Str,
    Int,
    Float,
    Bool,
    List,
}

/// One field of a Pydantic model. `default` is a JSON literal used when the field is absent.
pub struct Field {
    pub name: &'static str,
    pub kind: Kind,
    pub default: Option<&'static str>,
    /// `Optional[...]`: an explicit null is accepted.
    pub nullable: bool,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    /// `ge` / `le` bounds of integer fields.
    pub ge: Option<i64>,
    pub le: Option<i64>,
}

const fn field(name: &'static str, kind: Kind, default: Option<&'static str>) -> Field {
    Field { name, kind, default, nullable: false, min_length: None, max_length: None, ge: None, le: None }
}

/// Required `str`.
pub const fn required(name: &'static str) -> Field {
    field(name, Kind::Str, None)
}

/// `Optional[str] = None`.
pub const fn optional(name: &'static str) -> Field {
    Field { nullable: true, ..field(name, Kind::Str, Some("null")) }
}

impl Field {
    pub const fn min(self, n: usize) -> Self {
        Field { min_length: Some(n), ..self }
    }
    pub const fn max(self, n: usize) -> Self {
        Field { max_length: Some(n), ..self }
    }
    pub const fn int(name: &'static str) -> Self {
        field(name, Kind::Int, None)
    }
    pub const fn list(name: &'static str) -> Self {
        field(name, Kind::List, None)
    }
    pub const fn float(name: &'static str) -> Self {
        field(name, Kind::Float, None)
    }
    /// The field may be omitted; `default` is its JSON value then.
    pub const fn or(self, default: &'static str) -> Self {
        Field { default: Some(default), ..self }
    }
    pub const fn kind(self, kind: Kind) -> Self {
        Field { kind, ..self }
    }
    /// `Optional[T] = default`: null is accepted as well.
    pub const fn nullable(self) -> Self {
        Field { nullable: true, ..self }
    }
    pub const fn ge(self, n: i64) -> Self {
        Field { ge: Some(n), ..self }
    }
    pub const fn le(self, n: i64) -> Self {
        Field { le: Some(n), ..self }
    }
}

fn error(kind: &str, loc: Value, msg: &str, input: &Value) -> Value {
    json!({ "type": kind, "loc": loc, "msg": msg, "input": input })
}

fn coerce_int(value: &Value) -> Result<Value, (&'static str, &'static str)> {
    const PARSING: (&str, &str) = ("int_parsing", "Input should be a valid integer, unable to parse string as an integer");
    match value {
        Value::Number(n) if n.is_i64() || n.is_u64() => Ok(value.clone()),
        Value::Number(n) => match n.as_f64() {
            Some(f) if f.fract() == 0.0 && f.abs() < 9.0e15 => Ok(json!(f as i64)),
            _ => Err(("int_from_float", "Input should be a valid integer, got a number with a fractional part")),
        },
        Value::Bool(b) => Ok(json!(*b as i64)),
        Value::String(s) => s.trim().parse::<i64>().map(|n| json!(n)).map_err(|_| PARSING),
        _ => Err(("int_type", "Input should be a valid integer")),
    }
}

fn coerce_bool(value: &Value) -> Result<Value, (&'static str, &'static str)> {
    const PARSING: (&str, &str) = ("bool_parsing", "Input should be a valid boolean, unable to interpret input");
    match value {
        Value::Bool(_) => Ok(value.clone()),
        Value::Number(n) => match n.as_i64() {
            Some(0) => Ok(json!(false)),
            Some(1) => Ok(json!(true)),
            _ => Err(PARSING),
        },
        Value::String(s) => parse_bool_text(s).map(|b| json!(b)).ok_or(PARSING),
        _ => Err(("bool_type", "Input should be a valid boolean")),
    }
}

/// The strings Pydantic accepts as booleans.
pub fn parse_bool_text(text: &str) -> Option<bool> {
    match text.trim().to_lowercase().as_str() {
        "0" | "off" | "f" | "false" | "n" | "no" => Some(false),
        "1" | "on" | "t" | "true" | "y" | "yes" => Some(true),
        _ => None,
    }
}

fn check(field: &Field, value: &Value, loc: Value, errors: &mut Vec<Value>) -> Option<Value> {
    if value.is_null() && field.nullable {
        return Some(Value::Null);
    }
    let coerced = match field.kind {
        Kind::Str => match value {
            Value::String(_) => Ok(value.clone()),
            _ => Err(("string_type", "Input should be a valid string")),
        },
        Kind::Int => coerce_int(value),
        Kind::Float => match value {
            Value::Number(n) => Ok(json!(n.as_f64().unwrap_or_default())),
            Value::Bool(b) => Ok(json!(if *b { 1.0 } else { 0.0 })),
            Value::String(s) => s.trim().parse::<f64>().map(|f| json!(f)).map_err(|_| ("float_parsing", "Input should be a valid number, unable to parse string as a number")),
            _ => Err(("float_type", "Input should be a valid number")),
        },
        Kind::Bool => coerce_bool(value),
        Kind::List => match value {
            Value::Array(_) => Ok(value.clone()),
            _ => Err(("list_type", "Input should be a valid list")),
        },
    };
    match coerced {
        Err((kind, msg)) => {
            errors.push(error(kind, loc, msg, value));
            None
        }
        Ok(Value::String(text)) => {
            let chars = text.chars().count();
            let plural = |n: usize| if n == 1 { "" } else { "s" };
            if let Some(min) = field.min_length.filter(|min| chars < *min) {
                let msg = format!("String should have at least {min} character{}", plural(min));
                let mut e = error("string_too_short", loc, &msg, value);
                e["ctx"] = json!({ "min_length": min });
                errors.push(e);
                None
            } else if let Some(max) = field.max_length.filter(|max| chars > *max) {
                let msg = format!("String should have at most {max} character{}", plural(max));
                let mut e = error("string_too_long", loc, &msg, value);
                e["ctx"] = json!({ "max_length": max });
                errors.push(e);
                None
            } else {
                Some(Value::String(text))
            }
        }
        Ok(Value::Number(n)) if field.kind == Kind::Int => {
            let n_value = n.as_i64().unwrap_or(i64::MAX);
            if let Some(ge) = field.ge.filter(|ge| n_value < *ge) {
                let mut e = error("greater_than_equal", loc, &format!("Input should be greater than or equal to {ge}"), value);
                e["ctx"] = json!({ "ge": ge });
                errors.push(e);
                None
            } else if let Some(le) = field.le.filter(|le| n_value > *le) {
                let mut e = error("less_than_equal", loc, &format!("Input should be less than or equal to {le}"), value);
                e["ctx"] = json!({ "le": le });
                errors.push(e);
                None
            } else {
                Some(Value::Number(n))
            }
        }
        Ok(other) => Some(other),
    }
}

fn unprocessable(errors: Vec<Value>) -> Response {
    (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "detail": errors }))).into_response()
}

fn validate(input: &Value, fields: &[Field], location: &str, errors: &mut Vec<Value>) -> Map<String, Value> {
    validate_at(input, fields, &[json!(location)], errors)
}

/// Like `validate`, with `loc` starting at `prefix` (a nested model inside a list).
fn validate_at(input: &Value, fields: &[Field], prefix: &[Value], errors: &mut Vec<Value>) -> Map<String, Value> {
    let mut model = Map::new();
    for field in fields {
        let mut path = prefix.to_vec();
        path.push(json!(field.name));
        let loc = Value::Array(path);
        match input.get(field.name) {
            None => match field.default {
                Some(default) => {
                    model.insert(field.name.into(), serde_json::from_str(default).expect("valid default literal"));
                }
                None => errors.push(error("missing", loc, "Field required", input)),
            },
            Some(value) => {
                if let Some(value) = check(field, value, loc, errors) {
                    model.insert(field.name.into(), value);
                }
            }
        }
    }
    model
}

/// `List[Model]`: every item validated against `fields`, errors located at `prefix + [i]`
/// (FastAPI reports a non-object item as `model_attributes_type`, as at the top level).
/// Each valid item comes with its position in the list.
pub fn validate_items(list: &Value, fields: &[Field], prefix: &[Value], errors: &mut Vec<Value>) -> Vec<(usize, Map<String, Value>)> {
    let Some(items) = list.as_array() else { return Vec::new() };
    let mut out = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let mut path = prefix.to_vec();
        path.push(json!(i));
        if item.is_object() {
            out.push((i, validate_at(item, fields, &path, errors)));
        } else {
            errors.push(error("model_attributes_type", Value::Array(path), "Input should be a valid dictionary or object to extract fields from", item));
        }
    }
    out
}

/// `List[T]` items checked as `item` (its kind and bounds), errors at `prefix + [i]`.
pub fn check_items(list: &Value, item: &Field, prefix: &[Value], errors: &mut Vec<Value>) -> Value {
    let Some(items) = list.as_array() else { return list.clone() };
    let checked = items
        .iter()
        .enumerate()
        .filter_map(|(i, v)| {
            let mut path = prefix.to_vec();
            path.push(json!(i));
            check(item, v, Value::Array(path), errors)
        })
        .collect();
    Value::Array(checked)
}

/// HTTP 422 with these errors, as FastAPI answers.
pub fn unprocessable_errors(errors: Vec<Value>) -> Response {
    unprocessable(errors)
}

tokio::task_local! {
    /// Whether the request being handled declares a JSON body (set by `scope_content_type`).
    static JSON_CONTENT_TYPE: bool;
}

/// FastAPI's test: `application/json` or `application/*+json`, parameters and case ignored
/// (`email.message.Message`, which reads a malformed type as `text/plain`).
pub fn is_json_content_type(value: &str) -> bool {
    let media = value.split(';').next().unwrap_or("").trim().to_lowercase();
    if media.matches('/').count() != 1 {
        return false;
    }
    let (main, sub) = media.split_once('/').unwrap_or_default();
    main == "application" && (sub == "json" || sub.ends_with("+json"))
}

/// Middleware on the Rust routes: remembers the request's Content-Type for the body helpers
/// below, so every route reads its body the way FastAPI does without passing headers around.
pub async fn scope_content_type(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let json = request
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .is_some_and(|v| is_json_content_type(&String::from_utf8_lossy(v.as_bytes())));
    JSON_CONTENT_TYPE.scope(json, next.run(request)).await
}

/// What FastAPI hands to Pydantic for a non-empty body: the parsed JSON when the Content-Type
/// says JSON, the text otherwise (none counts as not JSON), so a JSON-looking `text/plain`
/// body fails the model's type check. Text that is not UTF-8 makes FastAPI fail with a 500
/// while it reports the error. Outside a request (unit tests) the body is read as JSON.
pub fn json_input(body: &Bytes) -> Result<Value, Response> {
    if !JSON_CONTENT_TYPE.try_with(|json| *json).unwrap_or(true) {
        return std::str::from_utf8(body).map(|text| Value::String(text.to_string())).map_err(|_| crate::py_compat::internal_server_error());
    }
    serde_json::from_slice(body).map_err(|e| {
        unprocessable(vec![json!({ "type": "json_invalid", "loc": ["body", e.column()], "msg": "JSON decode error",
                                   "input": {}, "ctx": { "error": e.to_string() } })])
    })
}

/// JSON body of a Pydantic model.
pub fn parse_body(body: &Bytes, fields: &[Field]) -> Result<Value, Response> {
    // FastAPI reads an empty body as no body at all, whatever its Content-Type
    if body.is_empty() {
        return Err(unprocessable(vec![error("missing", json!(["body"]), "Field required", &Value::Null)]));
    }
    let input = json_input(body)?;
    // a JSON null is no body either: FastAPI reports a required model body as missing
    if input.is_null() {
        return Err(unprocessable(vec![error("missing", json!(["body"]), "Field required", &Value::Null)]));
    }
    let mut errors = Vec::new();
    if !input.is_object() {
        errors.push(error("model_attributes_type", json!(["body"]), "Input should be a valid dictionary or object to extract fields from", &input));
        return Err(unprocessable(errors));
    }
    let model = validate(&input, fields, "body", &mut errors);
    if errors.is_empty() { Ok(Value::Object(model)) } else { Err(unprocessable(errors)) }
}

/// `Dict[str, Any] = Body(...)`: the body's JSON object (null counts as missing).
pub fn dict_body(body: &Bytes) -> Result<Map<String, Value>, Response> {
    let missing = || unprocessable(vec![error("missing", json!(["body"]), "Field required", &Value::Null)]);
    if body.trim_ascii().is_empty() {
        return Err(missing());
    }
    match json_input(body)? {
        Value::Object(map) => Ok(map),
        Value::Null => Err(missing()),
        other => Err(unprocessable(vec![error("dict_type", json!(["body"]), "Input should be a valid dictionary", &other)])),
    }
}

/// Like `parse_body`, but keeps only the fields the client sent (`exclude_unset=True`).
pub fn parse_body_set(body: &Bytes, fields: &[Field]) -> Result<Map<String, Value>, Response> {
    let model = parse_body(body, fields)?;
    let sent: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let Value::Object(model) = model else { unreachable!("parse_body returns an object") };
    Ok(model.into_iter().filter(|(k, _)| sent.get(k).is_some()).collect())
}

/// Query or path parameters (`location` is "query" or "path"); values arrive as text.
pub fn parse_params(params: &HashMap<String, String>, fields: &[Field], location: &str) -> Result<Value, Response> {
    let input = Value::Object(params.iter().map(|(k, v)| (k.clone(), Value::String(v.clone()))).collect());
    let mut errors = Vec::new();
    let model = validate(&input, fields, location, &mut errors);
    if errors.is_empty() { Ok(Value::Object(model)) } else { Err(unprocessable(errors)) }
}

/// The string value of a field, or "" when absent or null.
pub fn text(value: &Value, field: &str) -> String {
    value.get(field).and_then(Value::as_str).unwrap_or("").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(body: &str, fields: &[Field]) -> Result<Value, Vec<(String, String)>> {
        parse_body(&Bytes::from(body.to_string()), fields).map_err(|response| {
            let bytes = tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(axum::body::to_bytes(response.into_body(), 1 << 16))
                .unwrap();
            let v: Value = serde_json::from_slice(&bytes).unwrap();
            v["detail"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| (e["type"].as_str().unwrap().to_string(), e["loc"].as_array().unwrap().last().unwrap().to_string()))
                .collect()
        })
    }

    #[test]
    fn strings_and_lengths_like_pydantic() {
        let fields = [required("name").min(2).max(5), optional("key").max(3), required("pw")];
        assert!(outcome(r#"{"name":"abc","pw":"x"}"#, &fields).is_ok());
        assert_eq!(outcome(r#"{"name":"abc","pw":"x"}"#, &fields).unwrap()["key"], Value::Null);
        assert_eq!(
            outcome(r#"{"name":"a","key":"long","pw":1}"#, &fields).unwrap_err(),
            vec![("string_too_short".into(), "\"name\"".into()), ("string_too_long".into(), "\"key\"".into()),
                 ("string_type".into(), "\"pw\"".into())]
        );
        assert_eq!(outcome(r#"{"name":"abc"}"#, &fields).unwrap_err(), vec![("missing".into(), "\"pw\"".into())]);
        assert_eq!(outcome("nope", &fields).unwrap_err()[0].0, "json_invalid");
    }

    // Outcomes checked against FastAPI 0.141 (`email.message.Message` parses the type)
    #[test]
    fn json_content_types_like_fastapi() {
        for json in ["application/json", "APPLICATION/JSON; charset=utf-8", " application/json;", "application/merge-patch+json"] {
            assert!(is_json_content_type(json), "{json}");
        }
        for other in ["text/plain", "application/x-www-form-urlencoded", "application/jsonx", "text/json", "bogus", "", "application/json/x"] {
            assert!(!is_json_content_type(other), "{other}");
        }
    }

    #[tokio::test]
    async fn a_body_without_a_json_type_reaches_the_model_as_text() {
        let fields = [required("name")];
        let body = Bytes::from_static(br#"{"name":"x"}"#);
        let as_text = JSON_CONTENT_TYPE.scope(false, async { parse_body(&body, &fields).map_err(|r| r.status()) }).await;
        assert_eq!(as_text, Err(StatusCode::UNPROCESSABLE_ENTITY));
        assert_eq!(JSON_CONTENT_TYPE.scope(false, async { json_input(&body).ok() }).await, Some(json!(r#"{"name":"x"}"#)));
        let invalid = Bytes::from_static(b"\xff\xfe");
        assert_eq!(JSON_CONTENT_TYPE.scope(false, async { json_input(&invalid).map_err(|r| r.status()) }).await, Err(StatusCode::INTERNAL_SERVER_ERROR));
        assert!(JSON_CONTENT_TYPE.scope(true, async { parse_body(&body, &fields).is_ok() }).await);
        let empty = Bytes::new();
        assert_eq!(JSON_CONTENT_TYPE.scope(true, async { parse_body(&empty, &fields).map_err(|r| r.status()) }).await, Err(StatusCode::UNPROCESSABLE_ENTITY));
    }

    // Outcomes checked against Pydantic 2 with `hours: int`, `flag: bool = False`, `items: list`
    #[test]
    fn numbers_booleans_and_lists_like_pydantic() {
        let fields = [Field::int("hours"), Field::int("flag").kind(Kind::Bool).or("false"), Field::list("items")];
        let ok = outcome(r#"{"hours":"5","items":[]}"#, &fields).unwrap();
        assert_eq!((ok["hours"].clone(), ok["flag"].clone()), (json!(5), json!(false)));
        assert_eq!(outcome(r#"{"hours":true,"items":[],"flag":"yes"}"#, &fields).unwrap()["flag"], json!(true));
        assert_eq!(outcome(r#"{"hours":"x","items":[]}"#, &fields).unwrap_err()[0].0, "int_parsing");
        assert_eq!(outcome(r#"{"hours":5.5,"items":[]}"#, &fields).unwrap_err()[0].0, "int_from_float");
        assert_eq!(outcome(r#"{"hours":1,"items":"a"}"#, &fields).unwrap_err()[0].0, "list_type");
        assert_eq!(outcome(r#"{"hours":1,"items":[],"flag":"maybe"}"#, &fields).unwrap_err()[0].0, "bool_parsing");
    }
}
