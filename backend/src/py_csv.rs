// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Python's `csv.reader` / `csv.DictReader` with the default "excel" dialect: comma,
//! double quotes doubled inside quoted fields, quoted fields spanning lines, `\r\n`, `\n`
//! or `\r` line ends, and characters after a closing quote kept (non-strict mode).

/// Every record; a blank line is an empty record, as Python's reader returns `[]`.
pub fn read(text: &str) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let mut record: Vec<String> = Vec::new();
    let mut field = String::new();
    let (mut in_quotes, mut was_quoted, mut started) = (false, false, false);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            ',' => {
                record.push(std::mem::take(&mut field));
                was_quoted = false;
                started = true;
            }
            '"' if field.is_empty() && !was_quoted => {
                in_quotes = true;
                was_quoted = true;
                started = true;
            }
            '\r' | '\n' => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                if started || !field.is_empty() {
                    record.push(std::mem::take(&mut field));
                }
                records.push(std::mem::take(&mut record));
                was_quoted = false;
                started = false;
            }
            _ => {
                field.push(c);
                started = true;
            }
        }
    }
    if started || !field.is_empty() || in_quotes {
        record.push(field);
        records.push(record);
    }
    records
}

/// `csv.DictReader`: the first record names the columns, blank records are skipped, a
/// short record leaves its missing columns as `None`.
pub fn dict_rows(text: &str) -> Vec<Vec<(String, Option<String>)>> {
    let mut records = read(text).into_iter();
    let Some(header) = records.by_ref().find(|r| !r.is_empty()) else { return Vec::new() };
    records
        .filter(|r| !r.is_empty())
        .map(|r| header.iter().enumerate().map(|(i, name)| (name.clone(), r.get(i).cloned())).collect())
        .collect()
}

/// `row.get(key)` of a DictReader row; with repeated column names the last one wins, as
/// in the dict Python builds.
pub fn get<'a>(row: &'a [(String, Option<String>)], key: &str) -> Option<&'a str> {
    row.iter().rev().find(|(k, _)| k == key).and_then(|(_, v)| v.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_like_python_csv() {
        // list(csv.reader(io.StringIO('a,"b ""q""",c\r\n\r\n"multi\nline",x\nlast')))
        assert_eq!(
            read("a,\"b \"\"q\"\"\",c\r\n\r\n\"multi\nline\",x\nlast"),
            vec![vec!["a".to_string(), "b \"q\"".into(), "c".into()], vec![], vec!["multi\nline".into(), "x".into()], vec!["last".into()]]
        );
        // a quote inside an unquoted field is literal; characters after a closing quote are kept
        assert_eq!(read("ab\"c,\"x\"y\n"), vec![vec!["ab\"c".to_string(), "xy".into()]]);
        assert_eq!(read("a,\n"), vec![vec!["a".to_string(), String::new()]]);
    }

    #[test]
    fn dict_rows_fill_missing_columns_with_none() {
        let rows = dict_rows("Nome,IP\n\nPC1\nPC2,10.0.0.2,extra\n");
        assert_eq!(get(&rows[0], "Nome"), Some("PC1"));
        assert_eq!(get(&rows[0], "IP"), None);
        assert_eq!(get(&rows[1], "IP"), Some("10.0.0.2"));
        assert_eq!(rows.len(), 2);
    }
}
