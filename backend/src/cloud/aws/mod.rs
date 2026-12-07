// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part A: AWS, read only. Signature V4 (`sigv4`), the signed read calls (`request`), a small XML tree
//! (`xml`) and one module per service: EC2 (`ec2`), S3 (`s3`), IAM (`iam`), RDS (`rds`), CloudTrail
//! (`cloudtrail`). Only `Describe*`, `List*` and `Get*` actions (and STS `GetCallerIdentity`) exist.
//!
//! `not_checked` API names are `service:Action`, with `@region` for regional APIs
//! (`ec2:DescribeInstances@eu-west-1`).

pub mod cloudtrail;
pub mod ec2;
pub mod iam;
pub mod rds;
pub mod request;
pub mod s3;
pub mod sigv4;
pub mod xml;

use crate::cloud::http::Client;
use crate::cloud::model::{clean, Caps, Collection, CollectError, Credentials, Resource};
use request::{region_ok, Api, Ctx};
use serde_json::Value;
use xml::Node;

/// Where account-wide calls go when no region is configured (STS, DescribeRegions, ListBuckets).
pub const HOME_REGION: &str = "us-east-1";
/// The region recorded for account-wide resources (IAM, the account, CloudTrail).
pub const GLOBAL: &str = "global";
const STS_VERSION: &str = "2011-06-15";
/// More regions than AWS has: a guard against a hostile `DescribeRegions` answer.
pub(crate) const MAX_REGIONS: usize = 40;
/// A guard against a pagination token that never ends.
const MAX_PAGES: usize = 2_000;

/// What one collection gathered so far, with the resource cap (`Caps.max_resources`).
pub struct Sink {
    pub resources: Vec<Resource>,
    pub not_checked: Vec<(String, CollectError)>,
    max: usize,
}

impl Sink {
    pub fn new(max: usize) -> Self {
        Self { resources: Vec::new(), not_checked: Vec::new(), max }
    }

    pub fn full(&self) -> bool {
        self.resources.len() >= self.max
    }

    /// How many more resources fit.
    pub fn room(&self) -> usize {
        self.max.saturating_sub(self.resources.len())
    }

    pub fn push(&mut self, resource: Resource) {
        if !self.full() {
            self.resources.push(resource);
        }
    }

    /// Records an API that could not be read (once per API).
    pub fn deny(&mut self, api: impl Into<String>, error: CollectError) {
        let api = clean(&api.into());
        if !self.not_checked.iter().any(|(a, _)| *a == api) {
            self.not_checked.push((api, error));
        }
    }

    pub fn into_collection(self) -> Collection {
        Collection { resources: self.resources, not_checked: self.not_checked }
    }
}

/// A normalised resource; every string is cleaned, an empty name falls back to the id.
pub fn resource(kind: &str, provider_id: &str, region: &str, name: &str, data: Value) -> Resource {
    let provider_id = clean(provider_id);
    let name = match clean(name) {
        n if n.is_empty() => provider_id.clone(),
        n => n,
    };
    Resource { kind: kind.to_string(), provider_id, region: clean(region), name, data }
}

/// Cleaned, de-duplicated, non-empty strings (at most 64).
pub fn unique<'a>(items: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let item = clean(item);
        if !item.is_empty() && !out.contains(&item) && out.len() < 64 {
            out.push(item);
        }
    }
    out
}

/// Reads every page of a Query API (`token_in` request parameter, `token_out` answer path), handing
/// each page to `on_page`. Stops when the cap is reached. A failure is recorded in `not_checked`.
/// Returns true when every page was read.
pub(crate) async fn paged<F>(
    ctx: &Ctx<'_>,
    sink: &mut Sink,
    api: &Api<'_>,
    params: &[(&str, String)],
    token_in: &str,
    token_out: &[&str],
    mut on_page: F,
) -> bool
where
    F: FnMut(&Node, &mut Sink),
{
    let mut token: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let mut all = params.to_vec();
        if let Some(t) = &token {
            all.push((token_in, t.clone()));
        }
        let page = match ctx.query(api, &all).await {
            Ok(page) => page,
            Err(error) => {
                sink.deny(api.name(), error);
                return false;
            }
        };
        on_page(&page, sink);
        let next = page.opt(token_out).map(str::to_string);
        if next.is_none() {
            return true;
        }
        if sink.full() || next == token {
            return false;
        }
        token = next;
    }
    false
}

/// The regions of the account's config (`{"regions": [...]}`, empty = every enabled region).
pub fn configured_regions(config: &Value) -> Result<Vec<String>, CollectError> {
    let list = match config.get("regions") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(list)) => list,
        Some(_) => return Err(CollectError::InvalidInput),
    };
    let mut regions: Vec<String> = Vec::new();
    for item in list {
        let region = item.as_str().map(str::trim).filter(|r| region_ok(r)).ok_or(CollectError::InvalidInput)?;
        if !regions.iter().any(|r| r == region) {
            regions.push(region.to_string());
        }
    }
    if regions.len() > MAX_REGIONS {
        return Err(CollectError::InvalidInput);
    }
    Ok(regions)
}

/// `sts:GetCallerIdentity`: the account id these credentials belong to.
async fn caller_account(ctx: &Ctx<'_>, region: &str) -> Result<String, CollectError> {
    let api = Api { service: "sts", version: STS_VERSION, action: "GetCallerIdentity", region };
    let root = ctx.query(&api, &[]).await?;
    root.opt(&["GetCallerIdentityResult", "Account"])
        .filter(|a| a.len() == 12 && a.bytes().all(|b| b.is_ascii_digit()))
        .map(str::to_string)
        .ok_or(CollectError::BadAnswer)
}

/// One cheap identity call (`sts:GetCallerIdentity`).
pub async fn test(client: &Client, creds: &Credentials, config: &Value) -> Result<(), CollectError> {
    let ctx = Ctx::new(client, creds)?;
    let regions = configured_regions(config)?;
    let region = regions.first().map(String::as_str).unwrap_or(HOME_REGION);
    caller_account(&ctx, region).await.map(|_| ())
}

/// Everything readable, normalised (`cloud::model`); missing permissions go to `not_checked`.
pub async fn collect(client: &Client, creds: &Credentials, config: &Value, caps: &Caps) -> Collection {
    let mut sink = Sink::new(caps.max_resources);
    let identity = request::api_name("sts", "GetCallerIdentity", "");
    let ctx = match Ctx::new(client, creds) {
        Ok(ctx) => ctx,
        Err(error) => {
            sink.deny(identity, error);
            return sink.into_collection();
        }
    };
    let configured = match configured_regions(config) {
        Ok(regions) => regions,
        Err(error) => {
            sink.deny("config:regions", error);
            return sink.into_collection();
        }
    };
    let first = configured.first().map(String::as_str).unwrap_or(HOME_REGION);
    let account = match caller_account(&ctx, first).await {
        Ok(account) => account,
        Err(error) => {
            sink.deny(identity, error);
            return sink.into_collection();
        }
    };
    let regions = if configured.is_empty() { ec2::enabled_regions(&ctx, &mut sink).await } else { configured };

    iam::collect(&ctx, &account, &mut sink).await;
    s3::collect(&ctx, &account, &mut sink).await;
    for region in &regions {
        if sink.full() {
            break;
        }
        ec2::collect_region(&ctx, region, &mut sink).await;
        rds::collect_region(&ctx, region, &mut sink).await;
    }
    cloudtrail::collect(&ctx, &account, &regions, &mut sink).await;
    sink.into_collection()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn regions_from_config() {
        assert_eq!(configured_regions(&json!({})).unwrap(), Vec::<String>::new());
        assert_eq!(configured_regions(&json!({"regions": []})).unwrap(), Vec::<String>::new());
        assert_eq!(configured_regions(&json!({"regions": ["eu-west-1", " eu-west-1", "us-east-2"]})).unwrap(), vec!["eu-west-1", "us-east-2"]);
        assert_eq!(configured_regions(&json!({"regions": ["eu-west-1.evil.example"]})), Err(CollectError::InvalidInput));
        assert_eq!(configured_regions(&json!({"regions": "eu-west-1"})), Err(CollectError::InvalidInput));
        assert_eq!(configured_regions(&json!({"regions": [1]})), Err(CollectError::InvalidInput));
    }

    #[test]
    fn sink_caps_and_dedupes() {
        let mut sink = Sink::new(1);
        sink.push(resource("vm", "i-1", "eu-west-1", "", json!({})));
        sink.push(resource("vm", "i-2", "eu-west-1", "", json!({})));
        assert_eq!(sink.resources.len(), 1);
        assert_eq!(sink.resources[0].name, "i-1");
        sink.deny("ec2:DescribeVolumes@eu-west-1", CollectError::PermissionDenied);
        sink.deny("ec2:DescribeVolumes@eu-west-1", CollectError::RateLimited);
        assert_eq!(sink.not_checked, vec![("ec2:DescribeVolumes@eu-west-1".to_string(), CollectError::PermissionDenied)]);
    }

    #[test]
    fn collect_future_is_send() {
        fn assert_send<T: Send>(_: T) {}
        let client = Client::new();
        let creds = Credentials::new();
        let caps = Caps::for_profile(true);
        let config = json!({});
        assert_send(collect(&client, &creds, &config, &caps));
        assert_send(test(&client, &creds, &config));
    }
}
