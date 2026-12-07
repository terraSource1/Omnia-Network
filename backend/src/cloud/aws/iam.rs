// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! IAM (Query API, global): the account summary → `account` (root MFA, root access keys), and the
//! users' access keys → `key` (age, last use, active). IAM users are never root: `is_root` is false.

use super::request::{Api, Ctx};
use super::xml::Node;
use super::{paged, resource, Sink, GLOBAL, HOME_REGION};
use crate::cloud::model::{clean, CollectError, Resource};
use chrono::{DateTime, Utc};
use serde_json::json;

const VERSION: &str = "2010-05-08";
const PAGE: &str = "100";

fn api(action: &'static str) -> Api<'static> {
    Api { service: "iam", version: VERSION, action, region: HOME_REGION }
}

/// `GetAccountSummary` → (root_mfa, root_keys).
pub fn summary(root: &Node) -> (Option<bool>, Option<i64>) {
    let value = |key: &str| {
        root.list(&["GetAccountSummaryResult", "SummaryMap"], "entry").find(|e| e.text_at(&["key"]) == key).and_then(|e| e.int_at(&["value"]))
    };
    (value("AccountMFAEnabled").map(|v| v > 0), value("AccountAccessKeysPresent"))
}

fn parse_time(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text.trim()).ok().map(|t| t.with_timezone(&Utc))
}

fn days_since(text: &str, now: DateTime<Utc>) -> Option<i64> {
    parse_time(text).map(|t| (now - t).num_days().max(0))
}

/// One access key (`ListAccessKeys` member) with its last use (`None` = never used or not readable).
pub fn key(member: &Node, last_used: Option<&str>, now: DateTime<Utc>) -> Resource {
    let user = member.text_at(&["UserName"]);
    resource(
        "key",
        member.text_at(&["AccessKeyId"]),
        GLOBAL,
        user,
        json!({
            "owner": clean(user),
            "is_root": false,
            "age_days": days_since(member.text_at(&["CreateDate"]), now),
            "last_used_days": last_used.and_then(|t| days_since(t, now)),
            "active": member.text_at(&["Status"]) == "Active",
        }),
    )
}

pub async fn collect(ctx: &Ctx<'_>, account: &str, sink: &mut Sink) {
    let now = Utc::now();
    let call = api("GetAccountSummary");
    let (root_mfa, root_keys) = match ctx.query(&call, &[]).await {
        Ok(root) => summary(&root),
        Err(error) => {
            sink.deny(call.name(), error);
            (None, None)
        }
    };
    sink.push(resource("account", account, GLOBAL, account, json!({"root_mfa": root_mfa, "root_keys": root_keys})));

    let mut users: Vec<String> = Vec::new();
    let call = api("ListUsers");
    paged(ctx, sink, &call, &[("MaxItems", PAGE.into())], "Marker", &["ListUsersResult", "Marker"], |page, sink| {
        for member in page.list(&["ListUsersResult", "Users"], "member") {
            if users.len() < sink.room() {
                users.push(member.text_at(&["UserName"]).to_string());
            }
        }
    })
    .await;

    let list_keys = api("ListAccessKeys");
    let last_used = api("GetAccessKeyLastUsed");
    let mut last_used_readable = true;
    for user in users {
        if sink.full() {
            break;
        }
        let members = match ctx.query(&list_keys, &[("UserName", user)]).await {
            Ok(root) => root,
            Err(error) => {
                sink.deny(list_keys.name(), error);
                if stops(error) {
                    break;
                }
                continue;
            }
        };
        for member in members.list(&["ListAccessKeysResult", "AccessKeyMetadata"], "member") {
            let mut used: Option<String> = None;
            if last_used_readable {
                match ctx.query(&last_used, &[("AccessKeyId", member.text_at(&["AccessKeyId"]).to_string())]).await {
                    Ok(root) => used = root.opt(&["GetAccessKeyLastUsedResult", "AccessKeyLastUsed", "LastUsedDate"]).map(str::to_string),
                    Err(error) => {
                        sink.deny(last_used.name(), error);
                        last_used_readable = !stops(error);
                    }
                }
            }
            sink.push(key(member, used.as_deref(), now));
        }
    }
}

/// Errors after which asking again for the next user or key is pointless.
fn stops(error: CollectError) -> bool {
    matches!(error, CollectError::PermissionDenied | CollectError::AuthFailed | CollectError::RateLimited)
}

#[cfg(test)]
mod tests {
    use super::super::xml::parse;
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn key_ages() {
        let now = Utc.with_ymd_and_hms(2026, 11, 9, 12, 0, 0).unwrap();
        let member = parse(
            b"<member><UserName>ci-deploy</UserName><AccessKeyId>AKIAEXAMPLEKEY000001</AccessKeyId>\
              <Status>Active</Status><CreateDate>2026-01-01T00:00:00Z</CreateDate></member>",
        )
        .unwrap();
        let k = key(&member, Some("2026-11-01T12:00:00Z"), now);
        assert_eq!(k.kind, "key");
        assert_eq!(k.provider_id, "AKIAEXAMPLEKEY000001");
        assert_eq!(k.data, json!({"owner": "ci-deploy", "is_root": false, "age_days": 312, "last_used_days": 8, "active": true}));
        assert_eq!(key(&member, None, now).data["last_used_days"], serde_json::Value::Null);
    }

    #[test]
    fn summary_values() {
        let root = parse(
            b"<GetAccountSummaryResponse><GetAccountSummaryResult><SummaryMap>\
              <entry><key>AccountMFAEnabled</key><value>0</value></entry>\
              <entry><key>AccountAccessKeysPresent</key><value>1</value></entry>\
              </SummaryMap></GetAccountSummaryResult></GetAccountSummaryResponse>",
        )
        .unwrap();
        assert_eq!(summary(&root), (Some(false), Some(1)));
        assert_eq!(summary(&parse(b"<x/>").unwrap()), (None, None));
    }
}
