// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Arguments of the read tools: one list of parameters per tool gives both the JSON Schema the
//! agent sees and the validation of what it sends, so the two never drift apart.

use super::super::registry::{ToolError, MAX_PAGE};
use serde_json::{json, Map, Value};

/// Default `limit` of a paged list.
pub const DEFAULT_PAGE: i64 = 25;
/// Largest offset a cursor may carry (a list is never walked that far by an agent).
const MAX_OFFSET: i64 = 1_000_000;

#[derive(Clone, Copy)]
pub enum Kind {
    /// Free text of at most this many characters.
    Text(usize),
    /// One of a fixed list of values.
    Choice(&'static [&'static str]),
    Bool,
    /// An integer in this range.
    Int(i64, i64),
}

pub struct Param {
    pub name: &'static str,
    pub kind: Kind,
    pub description: &'static str,
}

pub const fn param(name: &'static str, kind: Kind, description: &'static str) -> Param {
    Param { name, kind, description }
}

/// `limit` and `cursor`, added to every paged list.
pub const LIMIT: Param = param("limit", Kind::Int(1, MAX_PAGE), "Items per page, 1-100 (default 25).");
pub const CURSOR: Param = param("cursor", Kind::Text(16), "The next_cursor of the previous page; omit for the first page.");

/// The JSON Schema of `params` (and of `limit`/`cursor` when `paged`), with `required` names.
pub fn schema(params: &[Param], required: &[&str], paged: bool) -> Value {
    let mut properties = Map::new();
    let paging: &[Param] = if paged { &[LIMIT, CURSOR] } else { &[] };
    for p in params.iter().chain(paging) {
        let mut prop = match p.kind {
            Kind::Text(max) => json!({ "type": "string", "maxLength": max }),
            Kind::Choice(values) => json!({ "type": "string", "enum": values }),
            Kind::Bool => json!({ "type": "boolean" }),
            Kind::Int(min, max) => json!({ "type": "integer", "minimum": min, "maximum": max }),
        };
        prop["description"] = json!(p.description);
        properties.insert(p.name.into(), prop);
    }
    json!({ "type": "object", "properties": properties, "required": required, "additionalProperties": false })
}

/// The validated arguments of one call.
pub struct Args<'a> {
    map: Option<&'a Map<String, Value>>,
}

fn invalid(text: String) -> ToolError {
    ToolError::InvalidArgs(text)
}

impl<'a> Args<'a> {
    /// Checks `args` against `params` (plus paging when `paged`): an object (or null), no
    /// unknown name, every value of the right type and range. Errors name the argument, never
    /// echo its value.
    pub fn parse(args: &'a Value, params: &[Param], required: &[&str], paged: bool) -> Result<Self, ToolError> {
        let map = match args {
            Value::Null => None,
            Value::Object(map) => Some(map),
            _ => return Err(invalid("the arguments must be an object".into())),
        };
        let paging: &[Param] = if paged { &[LIMIT, CURSOR] } else { &[] };
        let known = |name: &str| params.iter().chain(paging).find(|p| p.name == name);
        if let Some(map) = map {
            for (name, value) in map {
                let Some(p) = known(name) else {
                    return Err(invalid("unknown argument".into()));
                };
                if value.is_null() {
                    continue;
                }
                let ok = match p.kind {
                    Kind::Text(max) => value.as_str().is_some_and(|s| s.chars().count() <= max && !s.chars().any(char::is_control)),
                    Kind::Choice(values) => value.as_str().is_some_and(|s| values.contains(&s)),
                    Kind::Bool => value.is_boolean(),
                    Kind::Int(min, max) => value.as_i64().is_some_and(|n| (min..=max).contains(&n)),
                };
                if !ok {
                    return Err(invalid(format!("argument '{}' is not valid", p.name)));
                }
            }
        }
        for name in required {
            if map.and_then(|m| m.get(*name)).is_none_or(Value::is_null) {
                return Err(invalid(format!("argument '{name}' is required")));
            }
        }
        let parsed = Self { map };
        if paged {
            parsed.offset()?;
        }
        Ok(parsed)
    }

    fn get(&self, name: &str) -> Option<&'a Value> {
        self.map.and_then(|m| m.get(name)).filter(|v| !v.is_null())
    }

    /// A text or choice argument, trimmed; `None` when absent or empty.
    pub fn text(&self, name: &str) -> Option<&'a str> {
        self.get(name).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
    }

    pub fn flag(&self, name: &str) -> Option<bool> {
        self.get(name).and_then(Value::as_bool)
    }

    pub fn int(&self, name: &str) -> Option<i64> {
        self.get(name).and_then(Value::as_i64)
    }

    pub fn limit(&self) -> i64 {
        self.int("limit").unwrap_or(DEFAULT_PAGE)
    }

    /// The offset a cursor stands for (a decimal number, as `next_cursor` writes it).
    pub fn offset(&self) -> Result<i64, ToolError> {
        match self.text("cursor") {
            None => Ok(0),
            Some(raw) => raw
                .parse::<i64>()
                .ok()
                .filter(|n| (0..=MAX_OFFSET).contains(n))
                .ok_or_else(|| invalid("argument 'cursor' is not valid".into())),
        }
    }
}

/// `%text%` for a `LIKE ... ESCAPE '\'` filter: the wildcards of the text match themselves.
pub fn like(text: &str) -> String {
    let escaped = text.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
    format!("%{escaped}%")
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARAMS: [Param; 3] = [
        param("search", Kind::Text(8), "s"),
        param("status", Kind::Choice(&["online", "offline"]), "s"),
        param("kev", Kind::Bool, "k"),
    ];

    #[test]
    fn schema_lists_every_parameter_and_forbids_others() {
        let schema = schema(&PARAMS, &[], true);
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(schema["properties"]["status"]["enum"], json!(["online", "offline"]));
        assert_eq!(schema["properties"]["limit"]["maximum"], 100);
        assert!(schema["properties"]["cursor"].is_object());
    }

    #[test]
    fn arguments_are_checked() {
        assert!(Args::parse(&Value::Null, &PARAMS, &[], true).is_ok());
        assert!(Args::parse(&json!({ "search": "pc", "status": "online", "kev": true, "limit": 100 }), &PARAMS, &[], true).is_ok());
        for bad in [
            json!([]),
            json!({ "other": 1 }),
            json!({ "search": "far too long" }),
            json!({ "search": "a\u{0007}" }),
            json!({ "status": "gone" }),
            json!({ "kev": "yes" }),
            json!({ "limit": 101 }),
            json!({ "limit": 0 }),
            json!({ "cursor": "-1" }),
            json!({ "cursor": "abc" }),
        ] {
            assert!(matches!(Args::parse(&bad, &PARAMS, &[], true), Err(ToolError::InvalidArgs(_))), "{bad}");
        }
        assert!(Args::parse(&json!({ "limit": 5 }), &PARAMS, &[], false).is_err(), "no paging on a single item");
        assert!(Args::parse(&json!({}), &PARAMS, &["search"], false).is_err());
        let raw = json!({ "search": " pc ", "cursor": "50" });
        let args = Args::parse(&raw, &PARAMS, &[], true).unwrap();
        assert_eq!(args.text("search"), Some("pc"));
        assert_eq!(args.offset().unwrap(), 50);
        assert_eq!(args.limit(), DEFAULT_PAGE);
    }

    #[test]
    fn like_escapes_wildcards() {
        assert_eq!(like("50%_a\\"), "%50\\%\\_a\\\\%");
    }
}
