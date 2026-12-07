// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! A small read-only XML tree for the AWS Query and S3 answers (one page at a time). Any DTD is refused
//! (no entity expansion), depth and element count are capped, namespaces are dropped (local names).

use crate::cloud::model::CollectError;
use quick_xml::events::Event;
use quick_xml::Reader;

const MAX_DEPTH: usize = 48;
/// Elements in one answer (a page of 100 instances is a few thousand).
const MAX_NODES: usize = 150_000;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Node {
    pub name: String,
    pub text: String,
    pub children: Vec<Node>,
}

impl Node {
    pub fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }

    pub fn children<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// The node at this path of child names.
    pub fn at(&self, path: &[&str]) -> Option<&Node> {
        path.iter().try_fold(self, |node, name| node.child(name))
    }

    /// The items of a list element at `path` (`item` for EC2, `member` for IAM, or any element name).
    pub fn list<'a>(&'a self, path: &[&str], item: &'a str) -> impl Iterator<Item = &'a Node> + 'a {
        self.at(path).into_iter().flat_map(move |list| list.children(item))
    }

    /// The trimmed text at `path` ("" when absent).
    pub fn text_at(&self, path: &[&str]) -> &str {
        self.at(path).map(|n| n.text.trim()).unwrap_or("")
    }

    /// The text at `path`, `None` when absent or empty.
    pub fn opt(&self, path: &[&str]) -> Option<&str> {
        Some(self.text_at(path)).filter(|t| !t.is_empty())
    }

    /// `true`/`false` at `path`, `None` when absent or anything else.
    pub fn bool_at(&self, path: &[&str]) -> Option<bool> {
        match self.text_at(path) {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        }
    }

    pub fn int_at(&self, path: &[&str]) -> Option<i64> {
        self.text_at(path).parse().ok()
    }
}

fn local(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

/// Parses one answer into a tree; the root element is returned.
pub fn parse(body: &[u8]) -> Result<Node, CollectError> {
    let mut reader = Reader::from_reader(body);
    reader.config_mut().trim_text(true);
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;
    let mut count = 0usize;
    loop {
        let event = reader.read_event().map_err(|_| CollectError::BadAnswer)?;
        match event {
            Event::DocType(_) => return Err(CollectError::BadAnswer),
            // a second root element
            Event::Start(_) | Event::Empty(_) if root.is_some() => return Err(CollectError::BadAnswer),
            Event::Start(e) => {
                count += 1;
                if count > MAX_NODES || stack.len() >= MAX_DEPTH {
                    return Err(CollectError::BadAnswer);
                }
                stack.push(Node { name: local(e.local_name().as_ref()), ..Node::default() });
            }
            Event::Empty(e) => {
                count += 1;
                if count > MAX_NODES {
                    return Err(CollectError::BadAnswer);
                }
                let node = Node { name: local(e.local_name().as_ref()), ..Node::default() };
                match stack.last_mut() {
                    Some(parent) => parent.children.push(node),
                    None => root = Some(node),
                }
            }
            Event::Text(t) => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&t.unescape().map_err(|_| CollectError::BadAnswer)?);
                }
            }
            Event::CData(t) => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(std::str::from_utf8(&t.into_inner()).map_err(|_| CollectError::BadAnswer)?);
                }
            }
            Event::End(_) => {
                let node = stack.pop().ok_or(CollectError::BadAnswer)?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(node),
                    None => root = Some(node),
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !stack.is_empty() {
        return Err(CollectError::BadAnswer);
    }
    root.ok_or(CollectError::BadAnswer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lists_and_text() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<DescribeAddressesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
  <addressesSet><item><publicIp>203.0.113.7</publicIp><domain>vpc</domain></item><item><publicIp>a &amp; b</publicIp></item></addressesSet>
  <empty/>
</DescribeAddressesResponse>"#;
        let root = parse(xml).unwrap();
        assert_eq!(root.name, "DescribeAddressesResponse");
        let ips: Vec<&str> = root.list(&["addressesSet"], "item").map(|i| i.text_at(&["publicIp"])).collect();
        assert_eq!(ips, vec!["203.0.113.7", "a & b"]);
        assert!(root.child("empty").is_some());
        assert_eq!(root.opt(&["missing"]), None);
    }

    #[test]
    fn refuses_dtd_and_broken_xml() {
        let bomb = br#"<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><r>&b;</r>"#;
        assert_eq!(parse(bomb), Err(CollectError::BadAnswer));
        assert_eq!(parse(b"<a><b></a>"), Err(CollectError::BadAnswer));
        assert_eq!(parse(b"<a>"), Err(CollectError::BadAnswer));
        assert_eq!(parse(b""), Err(CollectError::BadAnswer));
        assert_eq!(parse(b"<a/><b/>"), Err(CollectError::BadAnswer));
    }

    #[test]
    fn caps_depth_and_size() {
        let deep = "<a>".repeat(MAX_DEPTH + 1) + &"</a>".repeat(MAX_DEPTH + 1);
        assert_eq!(parse(deep.as_bytes()), Err(CollectError::BadAnswer));
        let wide = format!("<r>{}</r>", "<i/>".repeat(MAX_NODES + 1));
        assert_eq!(parse(wide.as_bytes()), Err(CollectError::BadAnswer));
    }
}
