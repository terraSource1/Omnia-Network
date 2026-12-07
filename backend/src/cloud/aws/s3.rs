// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! S3 (REST, GET only): buckets → `bucket`. Public = the bucket policy status or a public ACL grant,
//! unless the public access block of the bucket or of the account (S3 Control) neutralises it;
//! encrypted = default encryption configured. An unreadable block counts as not set.

use super::request::{bucket_name_ok, region_ok, Ctx, S3Op};
use super::xml::Node;
use super::{resource, Sink, HOME_REGION};
use crate::cloud::model::{clean, CollectError, Resource};
use serde_json::json;

const PAGE: &str = "1000";
const MAX_PAGES: usize = 100;
const ALL_USERS: &str = "http://acs.amazonaws.com/groups/global/AllUsers";
const AUTHENTICATED_USERS: &str = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers";

fn deny(sink: &mut Sink, op: S3Op, error: CollectError) {
    sink.deny(format!("s3:{}", op.action()), error);
}

/// One bucket from `ListBuckets` (region when the answer carries it).
#[derive(Debug, Clone, PartialEq)]
pub struct Listed {
    pub name: String,
    pub region: Option<String>,
}

pub fn parse_list(root: &Node) -> Vec<Listed> {
    root.list(&["Buckets"], "Bucket")
        .map(|b| Listed { name: b.text_at(&["Name"]).to_string(), region: b.opt(&["BucketRegion"]).filter(|r| region_ok(r)).map(str::to_string) })
        .collect()
}

pub async fn collect(ctx: &Ctx<'_>, account: &str, sink: &mut Sink) {
    if sink.full() {
        return;
    }
    let mut buckets: Vec<Listed> = Vec::new();
    let mut token: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let mut params = vec![("max-buckets", PAGE.to_string())];
        if let Some(t) = &token {
            params.push(("continuation-token", t.clone()));
        }
        let page = match ctx.s3(S3Op::ListBuckets, None, HOME_REGION, &params).await {
            Ok(Some(page)) => page,
            Ok(None) => return deny(sink, S3Op::ListBuckets, CollectError::BadAnswer),
            Err(error) => return deny(sink, S3Op::ListBuckets, error),
        };
        buckets.extend(parse_list(&page).into_iter().take(sink.room().saturating_sub(buckets.len())));
        let next = page.opt(&["ContinuationToken"]).map(str::to_string);
        if next.is_none() || next == token || buckets.len() >= sink.room() {
            break;
        }
        token = next;
    }
    if buckets.is_empty() {
        return;
    }
    let account_block = match ctx.s3_account_block(account, HOME_REGION).await {
        Ok(found) => found.map(|root| parse_block(&root)).unwrap_or_default(),
        Err(error) => {
            sink.deny("s3control:GetPublicAccessBlock", error);
            Block::default()
        }
    };
    for listed in buckets {
        let bucket = read_bucket(ctx, sink, listed, account_block).await;
        sink.push(bucket);
    }
}

/// The parts of a public access block that matter here.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Block {
    pub ignore_public_acls: bool,
    pub restrict_public_buckets: bool,
}

impl Block {
    /// The block in force: a setting is on when the bucket or the account turns it on.
    pub fn with(self, other: Block) -> Block {
        Block {
            ignore_public_acls: self.ignore_public_acls || other.ignore_public_acls,
            restrict_public_buckets: self.restrict_public_buckets || other.restrict_public_buckets,
        }
    }
}

pub fn parse_block(root: &Node) -> Block {
    Block {
        ignore_public_acls: root.bool_at(&["IgnorePublicAcls"]) == Some(true),
        restrict_public_buckets: root.bool_at(&["RestrictPublicBuckets"]) == Some(true),
    }
}

pub fn acl_public(root: &Node) -> bool {
    root.list(&["AccessControlList"], "Grant").any(|g| matches!(g.text_at(&["Grantee", "URI"]), ALL_USERS | AUTHENTICATED_USERS))
}

pub fn encryption_set(root: &Node) -> bool {
    root.children("Rule").any(|r| r.opt(&["ApplyServerSideEncryptionByDefault", "SSEAlgorithm"]).is_some())
}

/// Public when the policy or the ACL makes it public and the access block in force does not
/// neutralise it; `None` when a part could not be read and nothing proves it public.
pub fn decide_public(policy_public: Option<bool>, block: Block, acl: Option<bool>) -> Option<bool> {
    let policy = if block.restrict_public_buckets { Some(false) } else { policy_public };
    let acl = if block.ignore_public_acls { Some(false) } else { acl };
    match (policy, acl) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

/// `GetBucketLocation` answers "" for us-east-1 and "EU" for the oldest eu-west-1 buckets.
pub fn location_region(root: &Node) -> Option<String> {
    match root.text.trim() {
        "" => Some(HOME_REGION.to_string()),
        "EU" => Some("eu-west-1".to_string()),
        other if region_ok(other) => Some(other.to_string()),
        _ => None,
    }
}

/// One S3 read: `Some(node)`, `Some(None)` for "not configured" (404), `None` when refused (recorded).
async fn read(ctx: &Ctx<'_>, sink: &mut Sink, op: S3Op, bucket: &str, region: &str) -> Option<Option<Node>> {
    match ctx.s3(op, Some(bucket), region, &[]).await {
        Ok(found) => Some(found),
        Err(error) => {
            deny(sink, op, error);
            None
        }
    }
}

async fn read_bucket(ctx: &Ctx<'_>, sink: &mut Sink, listed: Listed, account_block: Block) -> Resource {
    let unknown = |region: &str| resource("bucket", &listed.name, region, &listed.name, json!({"public": null, "encrypted": null}));
    if !bucket_name_ok(&listed.name) {
        return unknown("");
    }
    let region = match listed.region.clone() {
        Some(region) => region,
        None => match read(ctx, sink, S3Op::GetBucketLocation, &listed.name, HOME_REGION).await {
            Some(Some(root)) => match location_region(&root) {
                Some(region) => region,
                None => return unknown(""),
            },
            _ => return unknown(""),
        },
    };
    let name = listed.name.as_str();
    let policy = read(ctx, sink, S3Op::GetBucketPolicyStatus, name, &region).await.map(|found| match found {
        Some(root) => root.bool_at(&["IsPublic"]) == Some(true),
        None => false, // no bucket policy
    });
    let bucket_block = read(ctx, sink, S3Op::GetPublicAccessBlock, name, &region).await.and_then(|found| found.map(|r| parse_block(&r)));
    let block = bucket_block.unwrap_or_default().with(account_block);
    let acl = if block.ignore_public_acls {
        Some(false)
    } else {
        read(ctx, sink, S3Op::GetBucketAcl, name, &region).await.and_then(|found| found.map(|r| acl_public(&r)))
    };
    let encrypted = read(ctx, sink, S3Op::GetBucketEncryption, name, &region).await.map(|found| found.is_some_and(|r| encryption_set(&r)));
    resource("bucket", name, &clean(&region), name, json!({"public": decide_public(policy, block, acl), "encrypted": encrypted}))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOCK_ALL: Block = Block { ignore_public_acls: true, restrict_public_buckets: true };

    #[test]
    fn public_decision() {
        let none = Block::default();
        assert_eq!(decide_public(Some(true), none, Some(false)), Some(true));
        assert_eq!(decide_public(Some(true), BLOCK_ALL, None), Some(false));
        assert_eq!(decide_public(Some(false), none, Some(true)), Some(true));
        assert_eq!(decide_public(Some(false), none, Some(false)), Some(false));
        // something unreadable and nothing public: unknown, never "fine"
        assert_eq!(decide_public(None, none, Some(false)), None);
        assert_eq!(decide_public(Some(false), none, None), None);
        assert_eq!(decide_public(None, none, Some(true)), Some(true));
        // only the ACL is neutralised: a public policy stays public
        let acls_only = Block { ignore_public_acls: true, restrict_public_buckets: false };
        assert_eq!(decide_public(Some(true), acls_only, Some(true)), Some(true));
        assert_eq!(decide_public(Some(false), acls_only, None), Some(false));
    }

    #[test]
    fn account_block_adds_to_the_bucket_block() {
        let restrict = Block { ignore_public_acls: false, restrict_public_buckets: true };
        let ignore = Block { ignore_public_acls: true, restrict_public_buckets: false };
        assert_eq!(restrict.with(ignore), BLOCK_ALL);
        assert_eq!(Block::default().with(BLOCK_ALL), BLOCK_ALL);
        assert_eq!(Block::default().with(Block::default()), Block::default());
    }

    #[test]
    fn location_answers() {
        let parse = |x: &str| super::super::xml::parse(x.as_bytes()).unwrap();
        assert_eq!(location_region(&parse("<LocationConstraint/>")), Some("us-east-1".into()));
        assert_eq!(location_region(&parse("<LocationConstraint>EU</LocationConstraint>")), Some("eu-west-1".into()));
        assert_eq!(location_region(&parse("<LocationConstraint>eu-south-1</LocationConstraint>")), Some("eu-south-1".into()));
        assert_eq!(location_region(&parse("<LocationConstraint>x.evil</LocationConstraint>")), None);
    }
}
