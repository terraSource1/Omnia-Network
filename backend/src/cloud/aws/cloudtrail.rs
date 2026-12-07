// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! CloudTrail (JSON protocol): `DescribeTrails` in every region (shadow trails included), then
//! `GetTrailStatus` of each trail in its home region → one `audit_log` per account: enabled = some trail
//! is logging, all_regions = a logging trail is multi-region. Unreadable parts give `null`, never false.

use super::request::{api_name, region_ok, Ctx};
use super::{resource, Sink, GLOBAL};
use crate::cloud::model::{CollectError, Resource};
use serde_json::{json, Value};
use std::future::Future;

pub const TARGET_PREFIX: &str = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101";
const MAX_TRAILS: usize = 200;

/// The JSON read calls CloudTrail needs (the signed context in production, recorded answers in tests).
pub trait JsonApi {
    fn call(&self, region: &str, operation: &'static str, body: Value) -> impl Future<Output = Result<Value, CollectError>> + Send;
}

impl JsonApi for Ctx<'_> {
    fn call(&self, region: &str, operation: &'static str, body: Value) -> impl Future<Output = Result<Value, CollectError>> + Send {
        let region = region.to_string();
        async move { self.json("cloudtrail", TARGET_PREFIX, operation, &region, &body).await }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Trail {
    pub arn: String,
    pub home_region: String,
    pub multi_region: bool,
}

pub fn parse_trails(answer: &Value, seen_in: &str) -> Vec<Trail> {
    answer["trailList"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| {
            let arn = t["TrailARN"].as_str().filter(|a| a.starts_with("arn:") && a.len() <= 512)?;
            let home = t["HomeRegion"].as_str().filter(|r| region_ok(r)).unwrap_or(seen_in);
            Some(Trail { arn: arn.to_string(), home_region: home.to_string(), multi_region: t["IsMultiRegionTrail"] == json!(true) })
        })
        .collect()
}

/// The `audit_log` resource from what could be read.
pub fn audit_log(account: &str, trails: &[(Trail, Option<bool>)], complete_list: bool) -> Resource {
    let logging = |t: &&(Trail, Option<bool>)| t.1 == Some(true);
    let any_unknown = !complete_list || trails.iter().any(|t| t.1.is_none());
    let enabled = if trails.iter().any(|t| logging(&t)) {
        Some(true)
    } else if any_unknown {
        None
    } else {
        Some(false)
    };
    let all_regions = if trails.iter().filter(logging).any(|t| t.0.multi_region) {
        Some(true)
    } else if any_unknown {
        None
    } else {
        Some(false)
    };
    resource(
        "audit_log",
        &format!("cloudtrail:{account}"),
        GLOBAL,
        "CloudTrail",
        json!({"enabled": enabled, "all_regions": all_regions, "trails": trails.len()}),
    )
}

pub async fn collect<J: JsonApi>(api: &J, account: &str, regions: &[String], sink: &mut Sink) {
    if sink.full() {
        return;
    }
    let mut trails: Vec<Trail> = Vec::new();
    let mut read_regions = 0usize;
    for region in regions {
        match api.call(region, "DescribeTrails", json!({"includeShadowTrails": true})).await {
            Ok(answer) => {
                read_regions += 1;
                for trail in parse_trails(&answer, region) {
                    if trails.len() < MAX_TRAILS && !trails.iter().any(|t| t.arn == trail.arn) {
                        trails.push(trail);
                    }
                }
            }
            Err(error) => sink.deny(api_name("cloudtrail", "DescribeTrails", region), error),
        }
    }
    if read_regions == 0 {
        return; // nothing known; `not_checked` says why
    }
    let mut statuses: Vec<(Trail, Option<bool>)> = Vec::new();
    for trail in trails {
        let status = match api.call(&trail.home_region, "GetTrailStatus", json!({"Name": trail.arn})).await {
            Ok(answer) => answer["IsLogging"].as_bool(),
            Err(error) => {
                sink.deny(api_name("cloudtrail", "GetTrailStatus", &trail.home_region), error);
                None
            }
        };
        statuses.push((trail, status));
    }
    sink.push(audit_log(account, &statuses, read_regions == regions.len()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const ACCOUNT: &str = "123456789012";

    /// Recorded answers per (region, operation); `None` = AccessDenied.
    struct Recorded {
        answers: Vec<(&'static str, &'static str, Option<Value>)>,
        calls: Mutex<Vec<(String, &'static str, Value)>>,
    }

    impl JsonApi for Recorded {
        fn call(&self, region: &str, operation: &'static str, body: Value) -> impl Future<Output = Result<Value, CollectError>> + Send {
            self.calls.lock().unwrap().push((region.to_string(), operation, body));
            let found = self.answers.iter().find(|(r, o, _)| *r == region && *o == operation).map(|(_, _, a)| a.clone());
            async move {
                match found {
                    Some(Some(answer)) => Ok(answer),
                    Some(None) => Err(CollectError::PermissionDenied),
                    None => Err(CollectError::BadAnswer),
                }
            }
        }
    }

    fn recorded(answers: Vec<(&'static str, &'static str, Option<Value>)>) -> Recorded {
        Recorded { answers, calls: Mutex::new(Vec::new()) }
    }

    fn regions() -> Vec<String> {
        vec!["eu-west-1".into(), "us-east-1".into()]
    }

    fn trail(name: &str, home: &str, multi: bool) -> Value {
        json!({"Name": name, "TrailARN": format!("arn:aws:cloudtrail:{home}:{ACCOUNT}:trail/{name}"), "HomeRegion": home, "IsMultiRegionTrail": multi})
    }

    #[tokio::test]
    async fn multi_region_trail_logging() {
        let org = trail("org-trail", "us-east-1", true);
        let api = recorded(vec![
            ("eu-west-1", "DescribeTrails", Some(json!({"trailList": [org.clone()]}))),
            ("us-east-1", "DescribeTrails", Some(json!({"trailList": [org]}))),
            ("us-east-1", "GetTrailStatus", Some(json!({"IsLogging": true, "LatestDeliveryTime": 1.7e9}))),
        ]);
        let mut sink = Sink::new(10);
        collect(&api, ACCOUNT, &regions(), &mut sink).await;
        assert!(sink.not_checked.is_empty());
        assert_eq!(sink.resources.len(), 1);
        let log = &sink.resources[0];
        assert_eq!((log.kind.as_str(), log.provider_id.as_str(), log.region.as_str()), ("audit_log", "cloudtrail:123456789012", "global"));
        assert_eq!(log.data, json!({"enabled": true, "all_regions": true, "trails": 1}));
        // every call is a read, the status asked once in the home region
        let calls = api.calls.lock().unwrap();
        assert!(calls.iter().all(|(_, op, _)| crate::cloud::aws::request::is_read_action(op)));
        assert_eq!(calls.iter().filter(|(_, op, _)| *op == "GetTrailStatus").count(), 1);
    }

    #[tokio::test]
    async fn no_trail_means_off_and_stopped_single_region_trail() {
        let api = recorded(vec![("eu-west-1", "DescribeTrails", Some(json!({"trailList": []}))), ("us-east-1", "DescribeTrails", Some(json!({})))]);
        let mut sink = Sink::new(10);
        collect(&api, ACCOUNT, &regions(), &mut sink).await;
        assert_eq!(sink.resources[0].data, json!({"enabled": false, "all_regions": false, "trails": 0}));

        let api = recorded(vec![
            ("eu-west-1", "DescribeTrails", Some(json!({"trailList": [trail("local", "eu-west-1", false)]}))),
            ("us-east-1", "DescribeTrails", Some(json!({"trailList": []}))),
            ("eu-west-1", "GetTrailStatus", Some(json!({"IsLogging": true}))),
        ]);
        let mut sink = Sink::new(10);
        collect(&api, ACCOUNT, &regions(), &mut sink).await;
        assert_eq!(sink.resources[0].data, json!({"enabled": true, "all_regions": false, "trails": 1}));
    }

    #[tokio::test]
    async fn denied_parts_are_unknown_not_off() {
        // no region readable: no resource at all, both regions not checked
        let api = recorded(vec![("eu-west-1", "DescribeTrails", None), ("us-east-1", "DescribeTrails", None)]);
        let mut sink = Sink::new(10);
        collect(&api, ACCOUNT, &regions(), &mut sink).await;
        assert!(sink.resources.is_empty());
        assert_eq!(sink.not_checked.len(), 2);
        assert_eq!(sink.not_checked[0], ("cloudtrail:DescribeTrails@eu-west-1".to_string(), CollectError::PermissionDenied));

        // a trail whose status cannot be read: unknown
        let api = recorded(vec![
            ("eu-west-1", "DescribeTrails", Some(json!({"trailList": [trail("t", "eu-west-1", true)]}))),
            ("us-east-1", "DescribeTrails", Some(json!({"trailList": []}))),
            ("eu-west-1", "GetTrailStatus", None),
        ]);
        let mut sink = Sink::new(10);
        collect(&api, ACCOUNT, &regions(), &mut sink).await;
        assert_eq!(sink.resources[0].data, json!({"enabled": null, "all_regions": null, "trails": 1}));
        assert_eq!(sink.not_checked[0].0, "cloudtrail:GetTrailStatus@eu-west-1");

        // one region unreadable and nothing logging elsewhere: unknown
        let api = recorded(vec![("eu-west-1", "DescribeTrails", None), ("us-east-1", "DescribeTrails", Some(json!({"trailList": []})))]);
        let mut sink = Sink::new(10);
        collect(&api, ACCOUNT, &regions(), &mut sink).await;
        assert_eq!(sink.resources[0].data["enabled"], Value::Null);
    }

    #[tokio::test]
    async fn recorded_answers_stopped_multi_region_trail() {
        let parse = |text: &str| serde_json::from_str::<Value>(text).unwrap();
        let trails = parse(include_str!("../../../tests/fixtures/cloud/aws/cloudtrail_describe_trails.json"));
        let stopped = parse(include_str!("../../../tests/fixtures/cloud/aws/cloudtrail_get_trail_status_stopped.json"));
        let logging = parse(include_str!("../../../tests/fixtures/cloud/aws/cloudtrail_get_trail_status_logging.json"));
        // the multi-region trail is stopped, only the single-region one logs
        let api = recorded(vec![
            ("eu-west-1", "DescribeTrails", Some(trails.clone())),
            ("us-east-1", "DescribeTrails", Some(trails)),
            ("us-east-1", "GetTrailStatus", Some(stopped)),
            ("eu-west-1", "GetTrailStatus", Some(logging)),
        ]);
        let mut sink = Sink::new(10);
        collect(&api, ACCOUNT, &regions(), &mut sink).await;
        assert_eq!(sink.resources[0].data, json!({"enabled": true, "all_regions": false, "trails": 2}));
        let calls = api.calls.lock().unwrap();
        assert_eq!(calls[0].2, json!({"includeShadowTrails": true}));
        assert!(calls.iter().any(|(r, op, body)| r == "us-east-1" && *op == "GetTrailStatus" && body["Name"] == "arn:aws:cloudtrail:us-east-1:123456789012:trail/org-trail"));
    }

    #[test]
    fn hostile_trail_entries_are_dropped() {
        let answer = json!({"trailList": [{"TrailARN": "javascript:x"}, {"TrailARN": "arn:aws:cloudtrail:x", "HomeRegion": "evil.example/x"}, "junk"]});
        let trails = parse_trails(&answer, "eu-west-1");
        assert_eq!(trails, vec![Trail { arn: "arn:aws:cloudtrail:x".into(), home_region: "eu-west-1".into(), multi_region: false }]);
    }
}
