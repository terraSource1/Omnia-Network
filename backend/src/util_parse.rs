// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Small parsers shared by the routes and jobs (they were copied in several modules).

use crate::validation::{parse_params, Field};
use axum::response::Response;
use std::collections::HashMap;

/// An on/off switch from the environment: on unless it says `off`, `false`, `0` or `no` (any case, trimmed).
/// Unset counts as on.
pub fn switch_is_on(value: Option<&str>) -> bool {
    !matches!(value.map(|v| v.trim().to_lowercase()).as_deref(), Some("off" | "false" | "0" | "no"))
}

/// An integer path parameter, validated like FastAPI's `int` path (422 with `loc: ["path", name]` otherwise).
pub fn int_path(name: &'static str, raw: impl Into<String>) -> Result<i64, Response> {
    let params = HashMap::from([(name.to_string(), raw.into())]);
    parse_params(&params, &[Field::int(name)], "path").map(|v| v[name].as_i64().unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[test]
    fn switch_is_on_unless_it_says_off() {
        assert!(switch_is_on(None));
        for on in ["on", "1", "true", "yes", "", "anything"] {
            assert!(switch_is_on(Some(on)), "{on:?}");
        }
        for off in ["off", " OFF ", "false", "False", "0", "no", " No"] {
            assert!(!switch_is_on(Some(off)), "{off:?}");
        }
    }

    #[test]
    fn int_path_accepts_str_and_string() {
        assert_eq!(int_path("item_id", "42").ok(), Some(42));
        assert_eq!(int_path("item_id", String::from("-7")).ok(), Some(-7));
    }

    #[test]
    fn int_path_refuses_non_integers_with_422() {
        for bad in ["abc", "1.5", ""] {
            let response = int_path("item_id", bad).expect_err(bad);
            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY, "{bad:?}");
        }
    }
}
