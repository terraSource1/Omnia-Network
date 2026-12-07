// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The pieces of BeautifulSoup (`html.parser`) and `urllib.parse` the crawler's fingerprinting
//! uses (src/core/crawler_engine.py): the page title, the `<a href>` values, `urljoin` and the
//! `netloc` of a URL. Scanned devices control this markup: it is only read here, never
//! rendered or executed.

use std::net::{IpAddr, Ipv6Addr};

/// Elements whose content `html.parser` reads as text, not as tags.
const RAW_TEXT: [&str; 4] = ["script", "style", "title", "textarea"];

/// A few named entities (the common ones in device titles); others stay as text.
const ENTITIES: [(&str, &str); 22] = [
    ("amp", "&"), ("lt", "<"), ("gt", ">"), ("quot", "\""), ("apos", "'"), ("nbsp", "\u{a0}"),
    ("copy", "©"), ("reg", "®"), ("trade", "™"), ("euro", "€"), ("hellip", "…"), ("ndash", "–"),
    ("mdash", "—"), ("laquo", "«"), ("raquo", "»"), ("middot", "·"), ("auml", "ä"), ("ouml", "ö"),
    ("uuml", "ü"), ("szlig", "ß"), ("eacute", "é"), ("egrave", "è"),
];

/// Character references in text: bs4 turns `&name;` into its character, keeps an unknown
/// `&name` without its `;`; `attribute` follows `html.unescape`, which keeps unknown ones whole.
fn unescape(text: &str, attribute: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i + 1..];
        if let Some(body) = rest.strip_prefix('#') {
            let (hex, digits) = match body.strip_prefix(['x', 'X']) {
                Some(h) => (true, h),
                None => (false, body),
            };
            let len = digits.chars().take_while(|c| if hex { c.is_ascii_hexdigit() } else { c.is_ascii_digit() }).count();
            if len > 0 {
                let code = u32::from_str_radix(&digits[..len], if hex { 16 } else { 10 }).unwrap_or(u32::MAX);
                out.push(char::from_u32(code).filter(|c| *c != '\0').unwrap_or('\u{fffd}'));
                let consumed = body.len() - digits.len() + len;
                rest = &body[consumed..];
                rest = rest.strip_prefix(';').unwrap_or(rest);
                continue;
            }
        }
        let len = rest.chars().take_while(|c| c.is_ascii_alphanumeric()).count();
        let name = &rest[..len];
        let terminated = rest[len..].starts_with(';');
        match ENTITIES.iter().find(|(n, _)| *n == name) {
            Some((_, value)) if terminated || !attribute || ["amp", "lt", "gt", "quot"].contains(&name) => {
                out.push_str(value);
                rest = &rest[len + usize::from(terminated)..];
            }
            _ if len > 0 && !attribute && rest.as_bytes()[0].is_ascii_alphabetic() => {
                out.push('&');
                out.push_str(name);
                rest = &rest[len + usize::from(terminated)..];
            }
            _ => out.push('&'),
        }
    }
    out.push_str(rest);
    out
}

/// Where the raw text of the element opened at `content_start` ends, and where scanning goes on.
fn raw_text_end(html: &str, content_start: usize, name: &str) -> (usize, usize) {
    let lower = html[content_start..].to_ascii_lowercase();
    let closing = format!("</{name}");
    let Some(rel) = lower.find(&closing) else { return (html.len(), html.len()) };
    let end = content_start + rel;
    let after = html[end..].find('>').map_or(html.len(), |j| end + j + 1);
    (end, after)
}

/// One start tag at `start` (just after `<`): its lowercase name, `(name, value)` attributes
/// and the index after `>`.
fn start_tag(html: &str, start: usize) -> Option<(String, Vec<(String, String)>, usize)> {
    let bytes = html.as_bytes();
    if !bytes.get(start)?.is_ascii_alphabetic() {
        return None;
    }
    let mut i = start;
    while i < bytes.len() && !b"\t\n\r\x0c />\0".contains(&bytes[i]) {
        i += 1;
    }
    let name = html[start..i].to_ascii_lowercase();
    let mut attrs = Vec::new();
    loop {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            return Some((name, attrs, i));
        }
        if bytes[i] == b'>' {
            return Some((name, attrs, i + 1));
        }
        let key_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !b"/=>".contains(&bytes[i]) {
            i += 1;
        }
        if i == key_start {
            i += 1; // a stray '='
            continue;
        }
        let key = html[key_start..i].to_ascii_lowercase();
        let mut j = i;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        let mut value = String::new();
        if bytes.get(j) == Some(&b'=') {
            j += 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            match bytes.get(j) {
                Some(&q) if q == b'"' || q == b'\'' => {
                    let end = html[j + 1..].find(q as char).map_or(html.len(), |k| j + 1 + k);
                    value = unescape(&html[j + 1..end], true);
                    i = (end + 1).min(html.len());
                }
                _ => {
                    let end = html[j..].find(|c: char| c.is_ascii_whitespace() || c == '>').map_or(html.len(), |k| j + k);
                    value = unescape(&html[j..end], true);
                    i = end;
                }
            }
        }
        // bs4 keeps the last value of a repeated attribute
        attrs.retain(|(k, _)| *k != key);
        attrs.push((key, value));
    }
}

/// The page's `<title>` and the `href` of every `<a>`, in document order.
fn scan(html: &str) -> (Option<String>, Vec<String>) {
    let (mut title, mut hrefs) = (None, Vec::new());
    let mut i = 0;
    while let Some(rel) = html[i..].find('<') {
        let at = i + rel + 1;
        if html[at..].starts_with("!--") {
            i = html[at + 3..].find("-->").map_or(html.len(), |j| at + 3 + j + 3);
            continue;
        }
        let Some((name, attrs, after)) = start_tag(html, at) else {
            i = at;
            continue;
        };
        i = after;
        if name == "a" {
            if let Some((_, href)) = attrs.into_iter().find(|(k, _)| k == "href") {
                hrefs.push(href);
            }
        } else if RAW_TEXT.contains(&name.as_str()) && !html[..after].ends_with("/>") {
            let (end, next) = raw_text_end(html, after, &name);
            if name == "title" && title.is_none() {
                title = Some(unescape(&html[after..end], false));
            }
            i = next;
        }
    }
    (title, hrefs)
}

/// `soup.title.string.strip()`, or "" without a title.
pub fn title(html: &str) -> String {
    scan(html).0.map(|t| t.trim().to_string()).unwrap_or_default()
}

/// The `href` values of the page's links.
pub fn hrefs(html: &str) -> Vec<String> {
    scan(html).1
}

const SCHEME_CHARS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-.";

/// `urlsplit`: (scheme, netloc, path, query, fragment); Err where Python raises ValueError.
fn urlsplit(raw: &str, default_scheme: &str) -> Result<[String; 5], String> {
    let cleaned: String = raw.trim_start_matches(|c: char| c <= ' ').chars().filter(|c| !"\t\r\n".contains(*c)).collect();
    let mut url = cleaned.as_str();
    let mut scheme = default_scheme.to_string();
    if let Some(i) = url.find(':') {
        let head = &url[..i];
        if i > 0 && head.as_bytes()[0].is_ascii_alphabetic() && head.chars().all(|c| SCHEME_CHARS.contains(c)) {
            scheme = head.to_ascii_lowercase();
            url = &url[i + 1..];
        }
    }
    let mut netloc = "";
    if let Some(after) = url.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        netloc = &after[..end];
        url = &after[end..];
        if netloc.contains('[') != netloc.contains(']') {
            return Err("Invalid IPv6 URL".into());
        }
        let host_port = netloc.rsplit_once('@').map_or(netloc, |(_, h)| h);
        if let Some((before, bracketed)) = host_port.split_once('[') {
            let inner = bracketed.split_once(']').map_or(bracketed, |(ip, _)| ip);
            let address = inner.split_once('%').map_or(inner, |(ip, _)| ip);
            let valid = !before.is_empty() || inner.starts_with('v') || address.parse::<Ipv6Addr>().is_ok() || address.parse::<IpAddr>().is_ok();
            if !before.is_empty() || !valid {
                return Err("Invalid IPv6 URL".into());
            }
        }
    }
    let (rest, fragment) = url.split_once('#').unwrap_or((url, ""));
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    Ok([scheme, netloc.to_string(), path.to_string(), query.to_string(), fragment.to_string()])
}

/// `urlparse(url).netloc`
pub fn netloc(url: &str) -> Result<String, String> {
    Ok(urlsplit(url, "")?[1].clone())
}

const RELATIVE_SCHEMES: [&str; 20] = [
    "", "ftp", "http", "gopher", "nntp", "imap", "wais", "file", "https", "shttp", "mms", "prospero",
    "rtsp", "rtsps", "rtspu", "sftp", "svn", "svn+ssh", "ws", "wss",
];

/// `urllib.parse.urljoin(base, url)` for an http(s) base with a host.
pub fn urljoin(base: &str, url: &str) -> Result<String, String> {
    if url.is_empty() {
        return Ok(base.to_string());
    }
    let [bscheme, bnetloc, bpath, bquery, _] = urlsplit(base, "")?;
    let [scheme, netloc, path, query, fragment] = urlsplit(url, &bscheme)?;
    if scheme != bscheme || !RELATIVE_SCHEMES.contains(&scheme.as_str()) {
        return Ok(url.to_string());
    }
    let unsplit = |netloc: &str, path: &str, query: &str| {
        let mut out = format!("{scheme}://{netloc}");
        if !path.is_empty() && !path.starts_with('/') {
            out.push('/');
        }
        out.push_str(path);
        if !query.is_empty() {
            out.push('?');
            out.push_str(query);
        }
        if !fragment.is_empty() {
            out.push('#');
            out.push_str(&fragment);
        }
        out
    };
    if !netloc.is_empty() {
        return Ok(unsplit(&netloc, &path, &query));
    }
    if path.is_empty() {
        return Ok(unsplit(&bnetloc, &bpath, if query.is_empty() { &bquery } else { &query }));
    }
    let mut base_parts: Vec<&str> = bpath.split('/').collect();
    if base_parts.last() != Some(&"") {
        base_parts.pop();
    }
    let segments: Vec<&str> = if path.starts_with('/') {
        path.split('/').collect()
    } else {
        let mut all: Vec<&str> = base_parts;
        all.extend(path.split('/'));
        // empty segments in the middle are dropped
        let last = all.len() - 1;
        all.iter().enumerate().filter(|(i, s)| *i == 0 || *i == last || !s.is_empty()).map(|(_, s)| *s).collect()
    };
    let mut resolved: Vec<&str> = Vec::new();
    for segment in &segments {
        match *segment {
            ".." => {
                resolved.pop();
            }
            "." => {}
            other => resolved.push(other),
        }
    }
    if matches!(segments.last(), Some(&".") | Some(&"..")) {
        resolved.push("");
    }
    let joined = resolved.join("/");
    Ok(unsplit(&bnetloc, if joined.is_empty() { "/" } else { &joined }, &query))
}

/// The address httpx shows for a URL (`str(response.url)`): like the url crate's, except
/// that a URL written without a path keeps none.
pub fn httpx_display(url: &reqwest::Url, written: &str) -> String {
    let shown = url.to_string();
    let no_path = urlsplit(written, "").is_ok_and(|[_, netloc, path, ..]| !netloc.is_empty() && path.is_empty());
    if no_path && url.path() == "/" {
        let base_len = shown.find(['?', '#']).unwrap_or(shown.len());
        if shown[..base_len].ends_with('/') {
            return format!("{}{}", &shown[..base_len - 1], &shown[base_len..]);
        }
    }
    shown
}

#[cfg(test)]
mod tests {
    use super::*;

    // Expected values computed with BeautifulSoup 4.15 (html.parser) and Python 3.12's urllib
    #[test]
    fn title_like_beautifulsoup() {
        assert_eq!(title("<html><head><TITLE>  A &amp; B </TITLE></head>"), "A & B");
        assert_eq!(title("<title>A <b>x</b></title>"), "A <b>x</b>");
        assert_eq!(title("<svg><title>S</title></svg><title>R</title>"), "S");
        assert_eq!(title("<title>a &copy; &unknown; &#65;</title>"), "a © &unknown A");
        assert_eq!(title("<!-- <title>no</title> --><p>none</p>"), "");
        assert_eq!(title("<script>'<title>x</title>'</script>"), "");
    }

    #[test]
    fn links_like_beautifulsoup() {
        let html = r#"<a href="/a?x=1&amp;y=2">1</a><A HREF='b'>2</A><a name=x>3</a><abbr href="no">
            <script>"<a href='hidden'>"</script><a href=c.html target=_blank>4</a><a href="d" href="e">5</a><!-- <a href="f"> -->"#;
        assert_eq!(hrefs(html), vec!["/a?x=1&y=2", "b", "c.html", "e"]);
    }

    #[test]
    fn urljoin_like_python() {
        let base = "http://10.0.0.5:8080/dir/page";
        assert_eq!(urljoin(base, "x").unwrap(), "http://10.0.0.5:8080/dir/x");
        assert_eq!(urljoin(base, "../up").unwrap(), "http://10.0.0.5:8080/up");
        assert_eq!(urljoin(base, "/root/./a/..").unwrap(), "http://10.0.0.5:8080/root/");
        assert_eq!(urljoin(base, "?q=1").unwrap(), "http://10.0.0.5:8080/dir/page?q=1");
        assert_eq!(urljoin(base, "//other:81").unwrap(), "http://other:81");
        assert_eq!(urljoin(base, "HTTP://Host/p").unwrap(), "http://Host/p");
        assert_eq!(urljoin(base, "ftp://f/x").unwrap(), "ftp://f/x");
        assert_eq!(urljoin("http://10.0.0.5", "a b").unwrap(), "http://10.0.0.5/a b");
        assert!(urljoin(base, "http://[bad/").is_err());
        assert_eq!(netloc("http://u@h:80/x").unwrap(), "u@h:80");
    }

    #[test]
    fn display_keeps_httpx_form() {
        let u = reqwest::Url::parse("http://10.0.0.5:80").unwrap();
        assert_eq!(httpx_display(&u, "http://10.0.0.5:80"), "http://10.0.0.5");
        let u = reqwest::Url::parse("http://10.0.0.5:8080/").unwrap();
        assert_eq!(httpx_display(&u, "/"), "http://10.0.0.5:8080/");
    }
}
