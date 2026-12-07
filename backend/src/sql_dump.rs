// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `Connection.iterdump()` of Python 3.12 (Lib/sqlite3/dump.py): the same statements in the
//! same order, so SQL dumps written by Rust and by Python are interchangeable.

use sqlx::sqlite::SqliteConnection;

/// Every statement of the dump, without trailing newlines.
pub async fn iterdump(conn: &mut SqliteConnection) -> Result<Vec<String>, sqlx::Error> {
    let mut out = vec!["BEGIN TRANSACTION;".to_string()];
    let mut writable_schema = false;
    let mut sqlite_sequence = Vec::new();

    let tables: Vec<(String, String)> = sqlx::query_as(
        r#"SELECT "name", "sql" FROM "sqlite_master" WHERE "sql" NOT NULL AND "type" == 'table' ORDER BY "name""#,
    )
    .fetch_all(&mut *conn)
    .await?;
    for (table_name, sql) in tables {
        if table_name == "sqlite_sequence" {
            let rows: Vec<(String, i64)> = sqlx::query_as(r#"SELECT * FROM "sqlite_sequence";"#).fetch_all(&mut *conn).await?;
            sqlite_sequence.push(r#"DELETE FROM "sqlite_sequence""#.to_string());
            sqlite_sequence.extend(rows.into_iter().map(|(name, seq)| format!(r#"INSERT INTO "sqlite_sequence" VALUES('{name}',{seq})"#)));
            continue;
        } else if table_name == "sqlite_stat1" {
            // Python announces the statistics table and dumps its rows, but not its CREATE
            out.push(r#"ANALYZE "sqlite_master";"#.to_string());
        } else if table_name.starts_with("sqlite_") {
            continue;
        } else if sql.starts_with("CREATE VIRTUAL TABLE") {
            if !writable_schema {
                writable_schema = true;
                out.push("PRAGMA writable_schema=ON;".to_string());
            }
            out.push(format!(
                "INSERT INTO sqlite_master(type,name,tbl_name,rootpage,sql)VALUES('table','{0}','{0}',0,'{1}');",
                table_name.replace('\'', "''"),
                sql.replace('\'', "''"),
            ));
        } else {
            out.push(format!("{sql};"));
        }

        let ident = table_name.replace('"', "\"\"");
        let columns: Vec<(i64, String, String, i64, Option<String>, i64)> =
            sqlx::query_as(&format!(r#"PRAGMA table_info("{ident}")"#)).fetch_all(&mut *conn).await?;
        let values = columns
            .iter()
            .map(|(_, name, ..)| format!(r#"'||quote("{}")||'"#, name.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(",");
        let select = format!(r#"SELECT 'INSERT INTO "{ident}" VALUES({values})' FROM "{ident}";"#);
        let inserts: Vec<(String,)> = sqlx::query_as(&select).fetch_all(&mut *conn).await?;
        out.extend(inserts.into_iter().map(|(statement,)| format!("{statement};")));
    }

    let others: Vec<(String,)> =
        sqlx::query_as(r#"SELECT "sql" FROM "sqlite_master" WHERE "sql" NOT NULL AND "type" IN ('index', 'trigger', 'view')"#)
            .fetch_all(&mut *conn)
            .await?;
    out.extend(others.into_iter().map(|(sql,)| format!("{sql};")));

    if writable_schema {
        out.push("PRAGMA writable_schema=OFF;".to_string());
    }
    out.extend(sqlite_sequence.into_iter().map(|statement| format!("{statement};")));
    out.push("COMMIT;".to_string());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Connection;

    #[tokio::test]
    async fn dumps_schema_rows_and_sequences() {
        let mut conn = SqliteConnection::connect("sqlite::memory:").await.unwrap();
        for sql in [
            "CREATE TABLE b (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, score REAL, raw BLOB)",
            "INSERT INTO b (name, score, raw) VALUES ('it''s', 1.5, x'00ff'), (NULL, NULL, NULL)",
            "CREATE TABLE a (x)",
            "CREATE INDEX idx_b ON b(name)",
        ] {
            sqlx::query(sql).execute(&mut conn).await.unwrap();
        }
        let dump = iterdump(&mut conn).await.unwrap();
        assert_eq!(
            dump,
            [
                "BEGIN TRANSACTION;",
                "CREATE TABLE a (x);",
                "CREATE TABLE b (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, score REAL, raw BLOB);",
                r#"INSERT INTO "b" VALUES(1,'it''s',1.5,X'00FF');"#,
                r#"INSERT INTO "b" VALUES(2,NULL,NULL,NULL);"#,
                "CREATE INDEX idx_b ON b(name);",
                r#"DELETE FROM "sqlite_sequence";"#,
                r#"INSERT INTO "sqlite_sequence" VALUES('b',2);"#,
                "COMMIT;",
            ]
        );
    }
}
