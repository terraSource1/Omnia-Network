// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Rows as JSON objects, like Python's `dict(sqlite3.Row)`: every column in table order,
//! typed by the value SQLite actually stores (TEXT, INTEGER, REAL, NULL).

use serde_json::{Map, Value};
use sqlx::sqlite::SqliteRow;
use sqlx::{Column, Row, TypeInfo, ValueRef};

pub fn row_to_object(row: &SqliteRow) -> Map<String, Value> {
    let mut object = Map::new();
    for (index, column) in row.columns().iter().enumerate() {
        let raw = row.try_get_raw(index);
        let kind = raw.as_ref().map(|v| if v.is_null() { "NULL".to_string() } else { v.type_info().name().to_string() });
        let value = match kind.as_deref() {
            Ok("INTEGER") => row.try_get::<i64, _>(index).map(Value::from).unwrap_or(Value::Null),
            Ok("REAL") => row.try_get::<f64, _>(index).map(Value::from).unwrap_or(Value::Null),
            Ok("TEXT") => row.try_get::<String, _>(index).map(Value::from).unwrap_or(Value::Null),
            // Python would return bytes, which FastAPI cannot encode either
            Ok("BLOB") => row
                .try_get::<Vec<u8>, _>(index)
                .map(|b| Value::from(String::from_utf8_lossy(&b).into_owned()))
                .unwrap_or(Value::Null),
            _ => Value::Null,
        };
        object.insert(column.name().to_string(), value);
    }
    object
}

/// Binds every value of a JSON list, keeping JSON types (text, integer, null).
pub fn bind_values<'q>(
    mut q: sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments<'q>>,
    values: &'q [Value],
) -> sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments<'q>> {
    for v in values {
        q = match v {
            Value::Null => q.bind(None::<String>),
            Value::Bool(b) => q.bind(*b as i64),
            Value::Number(n) => match n.as_i64() {
                Some(i) => q.bind(i),
                None => q.bind(n.as_f64()),
            },
            Value::String(s) => q.bind(s.as_str()),
            other => q.bind(other.to_string()),
        };
    }
    q
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn columns_keep_order_and_stored_types() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, score REAL, note TEXT)").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO t (name, score) VALUES ('a', 1.5)").execute(&pool).await.unwrap();
        let row = sqlx::query("SELECT * FROM t").fetch_one(&pool).await.unwrap();
        let object = row_to_object(&row);
        assert_eq!(serde_json::to_string(&object).unwrap(), r#"{"id":1,"name":"a","score":1.5,"note":null}"#);
    }
}
