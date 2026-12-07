// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! OOXML (`.docx`, `.docm`, `.xlsm`, `.pptm`, ...): `vbaProject.bin` (read as CFB), external
//! relationship targets (templates, objects, protocol handlers), DDE fields and formulas, and
//! embedded objects (inspected one level deeper).

use crate::budget::Ctx;
use crate::text::{self, find};
use crate::{cfb, detect, zip, Kind};

/// XML parts read at most this far.
const MAX_XML_BYTES: usize = 4 * 1024 * 1024;

const PROTOCOL_HANDLERS: [&[u8]; 5] = [b"ms-msdt:", b"search-ms:", b"mhtml:", b"ms-officecmd:", b"ms-excel:ofe"];
const EXTERNAL_OBJECTS: [&[u8]; 4] = [b"/oleobject", b"/frame", b"/subdocument", b"/externallinkpath"];
const DDE_FORMULA: [&[u8]; 5] = [b"cmd|", b"powershell|", b"mshta|", b"msexcel|", b"rundll32|"];

/// The value of attribute `name` in the tag `tag` (lowercase text).
fn attr<'t>(tag: &'t [u8], name: &[u8]) -> Option<&'t [u8]> {
    let mut from = 0;
    while let Some(i) = find(tag, name, from) {
        from = i + 1;
        if i > 0 && !tag[i - 1].is_ascii_whitespace() {
            continue;
        }
        let rest = &tag[i + name.len()..];
        let Some(rest) = rest.strip_prefix(b"=") else { continue };
        let Some(&quote) = rest.first().filter(|q| **q == b'"' || **q == b'\'') else { continue };
        let end = rest[1..].iter().position(|&b| b == quote)?;
        return Some(&rest[1..1 + end]);
    }
    None
}

fn relationships(ctx: &mut Ctx, xml: &[u8]) {
    let lower: Vec<u8> = xml.iter().map(u8::to_ascii_lowercase).collect();
    let mut pos = 0;
    while let Some(start) = find(&lower, b"<relationship ", pos) {
        if !ctx.tick() {
            return;
        }
        let end = lower[start..].iter().position(|&b| b == b'>').map_or(lower.len(), |e| start + e);
        pos = end;
        let tag = &lower[start..end];
        let target = attr(tag, b"target").unwrap_or_default();
        let shown = || Some(text::clean(target));
        if PROTOCOL_HANDLERS.iter().any(|p| target.starts_with(p) || text::contains(target, p)) {
            ctx.add(Kind::OfficeProtocolHandler, shown());
        }
        if attr(tag, b"targetmode") != Some(b"external") {
            continue;
        }
        let kind = attr(tag, b"type").unwrap_or_default();
        if kind.ends_with(b"/attachedtemplate") {
            ctx.add(Kind::OfficeExternalTemplate, shown());
        } else if EXTERNAL_OBJECTS.iter().any(|t| kind.ends_with(t)) {
            ctx.add(Kind::OfficeExternalObject, shown());
        }
    }
}

/// Text of every `<w:instrText>` and `w:instr="..."` field of a Word part, lowercase.
fn field_codes(lower: &[u8]) -> Vec<u8> {
    let mut codes = Vec::new();
    let mut pos = 0;
    while let Some(start) = find(lower, b"<w:instrtext", pos) {
        let Some(open_end) = lower[start..].iter().position(|&b| b == b'>').map(|e| start + e + 1) else { break };
        let close = find(lower, b"</w:instrtext>", open_end).unwrap_or(lower.len());
        codes.extend_from_slice(&lower[open_end..close]);
        pos = close;
    }
    pos = 0;
    while let Some(i) = find(lower, b"w:instr=", pos) {
        let tag_end = lower[i..].iter().position(|&b| b == b'>').map_or(lower.len(), |e| i + e);
        if let Some(v) = attr(&lower[i.saturating_sub(1)..tag_end], b"w:instr") {
            codes.push(b' ');
            codes.extend_from_slice(v);
        }
        pos = tag_end.max(i + 1);
    }
    codes
}

fn dde(ctx: &mut Ctx, name: &str, xml: &[u8]) {
    let lower: Vec<u8> = xml.iter().map(u8::to_ascii_lowercase).collect();
    if name.starts_with("word/") {
        let codes = field_codes(&lower);
        let words: Vec<&[u8]> = codes.split(|b| b.is_ascii_whitespace() || *b == b'"').filter(|w| !w.is_empty()).collect();
        if words.iter().any(|w| *w == b"ddeauto" || *w == b"dde") {
            ctx.add(Kind::OfficeDde, Some(text::clean(&codes)));
        }
    } else if name.starts_with("xl/") {
        if text::contains(&lower, b"<ddelink") {
            ctx.add(Kind::OfficeDde, Some("ddeLink".into()));
        }
        if let Some(hit) = text::contains_any(&lower, &DDE_FORMULA) {
            ctx.add(Kind::OfficeDde, Some(text::clean(hit)));
        }
    }
}

/// Returns false when the archive is not OOXML (no `[Content_Types].xml`).
pub fn inspect(ctx: &mut Ctx, data: &[u8]) -> bool {
    let entries = zip::entries(ctx, data);
    if !entries.iter().any(|e| e.name == "[Content_Types].xml") {
        return false;
    }
    for entry in &entries {
        if !ctx.alive() {
            break;
        }
        let name = entry.name.to_ascii_lowercase();
        let xml_part = name.ends_with(".rels") || (name.ends_with(".xml") && (name.starts_with("word/") || name.starts_with("xl/")));
        if name.ends_with("vbaproject.bin") {
            ctx.add(Kind::OfficeVbaMacros, None);
            if let Some(bin) = zip::read(ctx, entry) {
                ctx.nested(|ctx| cfb::inspect_office(ctx, &bin));
            }
        } else if name.contains("/embeddings/") {
            if let Some(object) = zip::read(ctx, entry) {
                ctx.nested(|ctx| detect(ctx, &name, &object));
            }
        } else if xml_part {
            let Some(mut xml) = zip::read(ctx, entry) else { continue };
            xml.truncate(MAX_XML_BYTES);
            if name.ends_with(".rels") {
                relationships(ctx, &xml);
            } else {
                dde(ctx, &name, &xml);
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes() {
        let tag = br#"<relationship id="rid1" type="http://x/attachedtemplate" targetmode="external" target='http://1.2.3.4/t.dotm'"#;
        assert_eq!(attr(tag, b"target"), Some(&b"http://1.2.3.4/t.dotm"[..]));
        assert_eq!(attr(tag, b"targetmode"), Some(&b"external"[..]));
        assert_eq!(attr(tag, b"missing"), None);
    }

    #[test]
    fn split_field_codes() {
        let xml = br#"<w:r><w:instrText> DDE</w:instrText></w:r><w:r><w:instrText>AUTO c:\\windows\\cmd.exe</w:instrText></w:r>"#;
        let lower: Vec<u8> = xml.iter().map(u8::to_ascii_lowercase).collect();
        assert!(text::contains(&field_codes(&lower), b"ddeauto"));
        let simple = br#"<w:fldSimple w:instr=' DDEAUTO "c:\\x.exe" '/>"#.to_ascii_lowercase();
        assert!(text::contains(&field_codes(&simple), b"ddeauto"));
    }
}
