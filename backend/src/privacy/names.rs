// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Replacing a user name inside free text (audit details, the text log) by a pseudonym, without
//! touching longer words that only contain it ("admin" is not replaced inside "administrator").

/// Characters a user name is made of: a match must not touch one of them on either side. A dot
/// counts only between two such characters ("mario.rossi"), not at the end of a sentence.
fn joins(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '@')
}

fn bounded(before: &str, after: &str) -> bool {
    let mut back = before.chars().rev();
    let left = match back.next() {
        Some('.') => back.next().is_some_and(joins),
        Some(c) => joins(c),
        None => false,
    };
    let mut ahead = after.chars();
    let right = match ahead.next() {
        Some('.') => ahead.next().is_some_and(joins),
        Some(c) => joins(c),
        None => false,
    };
    !left && !right
}

fn quoted(before: &str, after: &str) -> bool {
    matches!((before.chars().next_back(), after.chars().next()), (Some('\''), Some('\'')) | (Some('"'), Some('"')))
}

/// `text` with `name` (ASCII case ignored) replaced by `with` wherever it stands as a whole word;
/// with `quoted_only`, only where it stands between quotes ('name' or "name"). `None` when
/// nothing matched.
pub fn replace_name(text: &str, name: &str, with: &str, quoted_only: bool) -> Option<String> {
    let needle = name.as_bytes();
    if needle.is_empty() || text.len() < needle.len() {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut copied, mut found) = (0, 0, false);
    while i + needle.len() <= bytes.len() {
        let end = i + needle.len();
        if text.is_char_boundary(i) && text.is_char_boundary(end) && bytes[i..end].eq_ignore_ascii_case(needle) {
            let (before, after) = (&text[..i], &text[end..]);
            let ok = if quoted_only { quoted(before, after) } else { bounded(before, after) };
            if ok {
                out.push_str(&text[copied..i]);
                out.push_str(with);
                copied = end;
                i = end;
                found = true;
                continue;
            }
        }
        i += 1;
    }
    if !found {
        return None;
    }
    out.push_str(&text[copied..]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::replace_name;

    #[test]
    fn whole_words_only_and_any_ascii_case() {
        let r = |t: &str| replace_name(t, "admin", "erased-1", false);
        assert_eq!(r("User 'admin' created by Admin."), Some("User 'erased-1' created by erased-1.".into()));
        assert_eq!(r("Password of 'bob' set by an administrator"), None);
        assert_eq!(r("sysadmin admin_2 admin-x admin.x admin@x"), None);
        assert_eq!(r("admin"), Some("erased-1".into()));
        assert_eq!(replace_name("mario.rossi logged in; mario.rossi.", "mario.rossi", "p", false), Some("p logged in; p.".into()));
        assert_eq!(replace_name("città: JÜRGEN ok", "jürgen", "p", false), None, "non-ASCII letters must match exactly");
        assert_eq!(replace_name("città: Jürgen ok", "Jürgen", "p", false), Some("città: p ok".into()));
    }

    #[test]
    fn quoted_only_needs_matching_quotes() {
        let r = |t: &str| replace_name(t, "bob", "p", true);
        assert_eq!(r("User 'bob' and \"BOB\" and bob"), Some("User 'p' and \"p\" and bob".into()));
        assert_eq!(r("'bob\" bob'"), None);
        assert_eq!(r(""), None);
        assert_eq!(replace_name("x", "", "p", false), None);
    }
}
