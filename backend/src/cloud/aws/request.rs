// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Signed AWS read calls through `cloud::http`: Query APIs (EC2, STS, IAM, RDS) and S3 as GETs, the
//! JSON protocol (CloudTrail) as a POST of a read operation. Every action is checked to be a read
//! before anything is built. Provider error answers are reduced to a `CollectError` code; throttling
//! waits (30 s in all per collection) before giving up with `rate_limited`.

use super::sigv4::{self, Keys};
use super::xml::{self, Node};
use crate::cloud::http::{Answer, Client};
use crate::cloud::model::{CollectError, Credentials};
use chrono::Utc;
use serde_json::Value;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Action names Omnia may call: reads only.
pub const READ_PREFIXES: [&str; 3] = ["Describe", "List", "Get"];
/// Total wait for throttled calls in one collection.
pub const WAIT_BUDGET: Duration = Duration::from_secs(30);
const FIRST_WAIT_MS: u64 = 1_000;
const MAX_WAIT_MS: u64 = 8_000;
const MAX_ATTEMPTS: u32 = 8;

/// The S3 Control path of the account-level public access block.
pub const S3_CONTROL_BLOCK_PATH: &str = "/v20180820/configuration/publicAccessBlock";

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// True for `Describe…`, `List…`, `Get…` action names (an upper-case letter after the prefix).
pub fn is_read_action(action: &str) -> bool {
    action.chars().all(|c| c.is_ascii_alphanumeric())
        && READ_PREFIXES.iter().any(|p| action.strip_prefix(p).and_then(|rest| rest.chars().next()).is_some_and(|c| c.is_ascii_uppercase()))
}

/// One Query API action in one region.
#[derive(Debug, Clone, Copy)]
pub struct Api<'a> {
    pub service: &'static str,
    pub version: &'static str,
    pub action: &'static str,
    pub region: &'a str,
}

impl Api<'_> {
    /// The global services answer on one endpoint (signed for us-east-1).
    fn global(&self) -> bool {
        self.service == "iam"
    }

    fn host(&self) -> String {
        if self.global() {
            format!("{}.amazonaws.com", self.service)
        } else {
            format!("{}.{}.amazonaws.com", self.service, self.region)
        }
    }

    fn signing_region(&self) -> &str {
        if self.global() {
            "us-east-1"
        } else {
            self.region
        }
    }

    /// The name used in `not_checked`: `service:Action`, plus `@region` for regional APIs.
    pub fn name(&self) -> String {
        api_name(self.service, self.action, if self.global() || self.service == "sts" { "" } else { self.region })
    }
}

pub fn api_name(service: &str, action: &str, region: &str) -> String {
    if region.is_empty() {
        format!("{service}:{action}")
    } else {
        format!("{service}:{action}@{region}")
    }
}

/// The S3 read operations (REST GETs); the sub-resource selects the operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S3Op {
    ListBuckets,
    GetBucketLocation,
    GetBucketPolicyStatus,
    GetPublicAccessBlock,
    GetBucketEncryption,
    GetBucketAcl,
}

impl S3Op {
    pub fn action(self) -> &'static str {
        match self {
            Self::ListBuckets => "ListBuckets",
            Self::GetBucketLocation => "GetBucketLocation",
            Self::GetBucketPolicyStatus => "GetBucketPolicyStatus",
            Self::GetPublicAccessBlock => "GetPublicAccessBlock",
            Self::GetBucketEncryption => "GetBucketEncryption",
            Self::GetBucketAcl => "GetBucketAcl",
        }
    }

    /// The query sub-resource (`?policyStatus`…); `None` for ListBuckets.
    pub fn subresource(self) -> Option<&'static str> {
        match self {
            Self::ListBuckets => None,
            Self::GetBucketLocation => Some("location"),
            Self::GetBucketPolicyStatus => Some("policyStatus"),
            Self::GetPublicAccessBlock => Some("publicAccessBlock"),
            Self::GetBucketEncryption => Some("encryption"),
            Self::GetBucketAcl => Some("acl"),
        }
    }
}

/// DNS-style bucket names only (they go into a host name or a path).
pub fn bucket_name_ok(name: &str) -> bool {
    let bytes = name.as_bytes();
    (3..=63).contains(&bytes.len())
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'.' || *b == b'-')
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && !name.contains("..")
}

/// Region names as AWS writes them (`eu-central-1`, `us-gov-west-1`); they go into host names.
pub fn region_ok(region: &str) -> bool {
    (5..=32).contains(&region.len())
        && region.split('-').count() >= 3
        && region.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && region.bytes().last().is_some_and(|b| b.is_ascii_digit())
        && !region.starts_with('-')
}

/// A 12-digit AWS account id (it goes into a host name).
pub fn account_ok(account: &str) -> bool {
    account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit())
}

fn key_id_ok(id: &str) -> bool {
    (16..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn secret_ok(secret: &str) -> bool {
    (16..=128).contains(&secret.len()) && secret.bytes().all(|b| b.is_ascii_graphic())
}

/// What one failed answer means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Throttled,
    Fail(CollectError),
}

const AUTH_CODES: [&str; 13] = [
    "InvalidClientTokenId",
    "SignatureDoesNotMatch",
    "AuthFailure",
    "IncompleteSignature",
    "InvalidAccessKeyId",
    "MissingAuthenticationToken",
    "ExpiredToken",
    "UnrecognizedClientException",
    "InvalidSignatureException",
    "RequestExpired",
    "RequestTimeTooSkewed",
    "InvalidToken",
    "AuthorizationHeaderMalformed",
];
const DENIED_CODES: [&str; 7] =
    ["AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError", "OptInRequired", "Blocked", "UnauthorizedAccess"];
const THROTTLE_CODES: [&str; 8] = [
    "Throttling",
    "ThrottlingException",
    "RequestLimitExceeded",
    "SlowDown",
    "TooManyRequestsException",
    "RequestThrottled",
    "RequestThrottledException",
    "PriorRequestNotComplete",
];

/// The error code of an XML (`<Code>`) or JSON (`__type`) error answer; only compared, never stored.
fn error_code(answer: &Answer) -> String {
    if let Some(kind) = answer.header("x-amzn-errortype") {
        return short_type(kind);
    }
    if let Ok(json) = serde_json::from_slice::<Value>(&answer.body) {
        return json.get("__type").and_then(Value::as_str).map(short_type).unwrap_or_default();
    }
    let Ok(root) = xml::parse(&answer.body) else { return String::new() };
    [&["Code"][..], &["Error", "Code"], &["Errors", "Error", "Code"]]
        .iter()
        .find_map(|path| root.opt(path))
        .unwrap_or("")
        .to_string()
}

/// `com.amazonaws.x#AccessDeniedException` or `AccessDeniedException:http://…` → `AccessDeniedException`.
fn short_type(kind: &str) -> String {
    let after_hash = kind.rsplit('#').next().unwrap_or(kind);
    after_hash.split(':').next().unwrap_or("").trim().to_string()
}

fn verdict(answer: &Answer) -> Verdict {
    let code = error_code(answer);
    let code = code.as_str();
    if THROTTLE_CODES.contains(&code) || answer.status == 429 {
        Verdict::Throttled
    } else if AUTH_CODES.contains(&code) {
        Verdict::Fail(CollectError::AuthFailed)
    } else if DENIED_CODES.contains(&code) || answer.status == 403 {
        Verdict::Fail(CollectError::PermissionDenied)
    } else if answer.status == 401 {
        Verdict::Fail(CollectError::AuthFailed)
    } else if answer.status == 503 && code.is_empty() {
        Verdict::Throttled
    } else if answer.status >= 500 {
        Verdict::Fail(CollectError::Network)
    } else {
        Verdict::Fail(CollectError::BadAnswer)
    }
}

/// One collection's signing context. Holds the opened key pair (never printed: no `Debug`).
pub struct Ctx<'a> {
    client: &'a Client,
    key_id: String,
    secret: String,
    wait_left_ms: AtomicU64,
}

/// What a signed call returns: the body, or `None` for a 404 (S3 "no such configuration").
type Reply = Result<Option<Vec<u8>>, CollectError>;

impl<'a> Ctx<'a> {
    /// Checks the credentials' shape (`access_key_id`, `secret_access_key`); nothing is sent yet.
    pub fn new(client: &'a Client, creds: &Credentials) -> Result<Self, CollectError> {
        Self::with_wait(client, creds, WAIT_BUDGET)
    }

    pub(crate) fn with_wait(client: &'a Client, creds: &Credentials, budget: Duration) -> Result<Self, CollectError> {
        let field = |name: &str| creds.get(name).and_then(Value::as_str).map(str::trim).unwrap_or("");
        let (key_id, secret) = (field("access_key_id"), field("secret_access_key"));
        if !key_id_ok(key_id) || !secret_ok(secret) {
            return Err(CollectError::InvalidInput);
        }
        Ok(Self { client, key_id: key_id.to_string(), secret: secret.to_string(), wait_left_ms: AtomicU64::new(budget.as_millis() as u64) })
    }

    /// Signs and sends a GET, retrying while throttled and the wait budget lasts.
    /// `extra` are further headers to sign and send (names lower-case).
    async fn signed_get(&self, service: &str, region: &str, host: &str, path: &str, query: &[(String, String)], extra: Vec<(&str, String)>) -> Reply {
        let query_text = sigv4::canonical_query(query);
        let url = if query_text.is_empty() { format!("https://{host}{path}") } else { format!("https://{host}{path}?{query_text}") };
        let (url, extra) = (&url, &extra);
        self.with_retry(|| async move {
            let req = sigv4::Request { method: "GET", host, path, query, headers: extra, payload: b"", region, service, now: Utc::now() };
            let mut headers = sigv4::sign(&self.keys(), &req);
            headers.extend(extra.iter().cloned());
            self.client.get(url, &headers).await
        })
        .await
    }

    fn keys(&self) -> Keys<'_> {
        Keys { id: &self.key_id, secret: &self.secret }
    }

    async fn with_retry<F, Fut>(&self, send: F) -> Reply
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<Answer, CollectError>>,
    {
        for attempt in 0..MAX_ATTEMPTS {
            let answer = send().await?;
            match answer.status {
                200 => return Ok(Some(answer.body)),
                404 => return Ok(None),
                _ => {}
            }
            match verdict(&answer) {
                Verdict::Fail(error) => return Err(error),
                Verdict::Throttled => {
                    let left = self.wait_left_ms.load(Ordering::Relaxed);
                    if left == 0 {
                        return Err(CollectError::RateLimited);
                    }
                    let wait = (FIRST_WAIT_MS << attempt.min(3)).min(MAX_WAIT_MS).min(left);
                    self.wait_left_ms.store(left - wait, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                }
            }
        }
        Err(CollectError::RateLimited)
    }

    /// A Query API read (`?Action=…&Version=…`). Refuses any action that is not a read.
    pub async fn query(&self, api: &Api<'_>, params: &[(&str, String)]) -> Result<Node, CollectError> {
        if !is_read_action(api.action) || !(api.global() || region_ok(api.region)) {
            return Err(CollectError::InvalidInput);
        }
        let mut query: Vec<(String, String)> = vec![("Action".into(), api.action.into()), ("Version".into(), api.version.into())];
        query.extend(params.iter().map(|(k, v)| (k.to_string(), v.clone())));
        let host = api.host();
        let body = self.signed_get(api.service, api.signing_region(), &host, "/", &query, Vec::new()).await?.ok_or(CollectError::BadAnswer)?;
        xml::parse(&body)
    }

    /// An S3 read. `None` = 404 (e.g. no bucket policy, no public access block configured).
    pub async fn s3(&self, op: S3Op, bucket: Option<&str>, region: &str, params: &[(&str, String)]) -> Result<Option<Node>, CollectError> {
        if !is_read_action(op.action()) || !region_ok(region) || bucket.is_some_and(|b| !bucket_name_ok(b)) {
            return Err(CollectError::InvalidInput);
        }
        // virtual-hosted style, or path style for names with dots (they break the TLS wildcard)
        // (the location is asked on the global endpoint, which answers for buckets of every region)
        let (host, path) = match bucket {
            Some(b) if op == S3Op::GetBucketLocation => ("s3.amazonaws.com".to_string(), format!("/{b}")),
            Some(b) if !b.contains('.') => (format!("{b}.s3.{region}.amazonaws.com"), "/".to_string()),
            Some(b) => (format!("s3.{region}.amazonaws.com"), format!("/{b}")),
            None => (format!("s3.{region}.amazonaws.com"), "/".to_string()),
        };
        let mut query: Vec<(String, String)> = op.subresource().map(|s| vec![(s.to_string(), String::new())]).unwrap_or_default();
        query.extend(params.iter().map(|(k, v)| (k.to_string(), v.clone())));
        let extra = vec![("x-amz-content-sha256", EMPTY_SHA256.to_string())];
        match self.signed_get("s3", region, &host, &path, &query, extra).await? {
            Some(body) => xml::parse(&body).map(Some),
            None => Ok(None),
        }
    }

    /// S3 Control `GetPublicAccessBlock`: the account-level public access block (`None` = not set).
    pub async fn s3_account_block(&self, account: &str, region: &str) -> Result<Option<Node>, CollectError> {
        if !account_ok(account) || !region_ok(region) {
            return Err(CollectError::InvalidInput);
        }
        let host = format!("{account}.s3-control.{region}.amazonaws.com");
        let extra = vec![("x-amz-account-id", account.to_string()), ("x-amz-content-sha256", EMPTY_SHA256.to_string())];
        match self.signed_get("s3", region, &host, S3_CONTROL_BLOCK_PATH, &[], extra).await? {
            Some(body) => xml::parse(&body).map(Some),
            None => Ok(None),
        }
    }

    /// A JSON-protocol read (CloudTrail): `POST /` with `X-Amz-Target: <prefix>.<operation>`.
    pub async fn json(&self, service: &'static str, target_prefix: &str, operation: &str, region: &str, body: &Value) -> Result<Value, CollectError> {
        if !is_read_action(operation) || !region_ok(region) {
            return Err(CollectError::InvalidInput);
        }
        let host = format!("{service}.{region}.amazonaws.com");
        let url = format!("https://{host}/");
        let payload = serde_json::to_vec(body).map_err(|_| CollectError::InvalidInput)?;
        let extra: Vec<(&str, String)> =
            vec![("content-type", "application/x-amz-json-1.1".to_string()), ("x-amz-target", format!("{target_prefix}.{operation}"))];
        let (host, url, payload, extra) = (&host, &url, &payload, &extra);
        let reply = self
            .with_retry(|| async move {
                let req = sigv4::Request {
                    method: "POST",
                    host,
                    path: "/",
                    query: &[],
                    headers: extra,
                    payload,
                    region,
                    service,
                    now: Utc::now(),
                };
                let mut headers = sigv4::sign(&self.keys(), &req);
                headers.extend(extra.iter().cloned());
                self.post_json(url, &headers, payload).await
            })
            .await?;
        let body = reply.ok_or(CollectError::BadAnswer)?;
        serde_json::from_slice(&body).map_err(|_| CollectError::BadAnswer)
    }

    /// The JSON-protocol transport (`cloud::http` allows only the CloudTrail read targets).
    async fn post_json(&self, url: &str, headers: &[(&str, String)], payload: &[u8]) -> Result<Answer, CollectError> {
        self.client.post_aws_json(url, headers, payload.to_vec()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn answer(status: u16, body: &str) -> Answer {
        Answer { status, headers: Vec::new(), body: body.as_bytes().to_vec() }
    }

    #[test]
    fn only_read_actions() {
        for ok in ["DescribeInstances", "ListUsers", "GetCallerIdentity", "GetBucketPolicyStatus", "GetTrailStatus"] {
            assert!(is_read_action(ok), "{ok}");
        }
        for bad in ["TerminateInstances", "Getaway", "Describe", "DeleteBucket", "PutBucketPolicy", "ListUsers&Action=DeleteUser", "", "describeInstances"] {
            assert!(!is_read_action(bad), "{bad}");
        }
    }

    #[test]
    fn names_and_regions_are_checked() {
        assert!(region_ok("eu-central-1") && region_ok("us-gov-west-1") && region_ok("ap-southeast-4"));
        for bad in ["", "eu", "eu-central", "EU-central-1", "eu-central-1.evil.example", "eu central-1", "a-b-c/d-1"] {
            assert!(!region_ok(bad), "{bad}");
        }
        assert!(bucket_name_ok("logs-omnia") && bucket_name_ok("www.example.com"));
        for bad in ["ab", "Upper", "-x-", "a..b", "a/b", "x_y.z", "bucket.", &"a".repeat(64)] {
            assert!(!bucket_name_ok(bad), "{bad}");
        }
    }

    #[test]
    fn error_answers_become_codes() {
        let ec2 = "<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>secret detail</Message></Error></Errors></Response>";
        assert_eq!(verdict(&answer(403, ec2)), Verdict::Fail(CollectError::PermissionDenied));
        let iam = "<ErrorResponse><Error><Type>Sender</Type><Code>InvalidClientTokenId</Code></Error></ErrorResponse>";
        assert_eq!(verdict(&answer(403, iam)), Verdict::Fail(CollectError::AuthFailed));
        let throttle = "<ErrorResponse><Error><Code>Throttling</Code></Error></ErrorResponse>";
        assert_eq!(verdict(&answer(400, throttle)), Verdict::Throttled);
        assert_eq!(verdict(&answer(503, "<Error><Code>SlowDown</Code></Error>")), Verdict::Throttled);
        assert_eq!(verdict(&answer(500, "")), Verdict::Fail(CollectError::Network));
        assert_eq!(verdict(&answer(400, "<x/>")), Verdict::Fail(CollectError::BadAnswer));
        let json = answer(400, r#"{"__type":"com.amazonaws.cloudtrail#AccessDeniedException","message":"no"}"#);
        assert_eq!(verdict(&json), Verdict::Fail(CollectError::PermissionDenied));
    }

    #[test]
    fn credentials_shape_is_checked() {
        let client = Client::new();
        let creds = |id: &str, secret: &str| json!({"access_key_id": id, "secret_access_key": secret}).as_object().unwrap().clone();
        assert!(Ctx::new(&client, &creds("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")).is_ok());
        assert!(Ctx::new(&client, &creds("akia lower", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")).is_err());
        assert!(Ctx::new(&client, &creds("AKIAIOSFODNN7EXAMPLE", "short")).is_err());
        assert!(Ctx::new(&client, &creds("AKIAIOSFODNN7EXAMPLE", "with space inside the secret key")).is_err());
        assert!(Ctx::new(&client, &serde_json::Map::new()).is_err());
    }

    /// A loopback server that always answers "throttled"; returns its base URL and the hit counter.
    async fn always_throttled() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    let _ = socket.read(&mut buf).await;
                    let body = "<Response><Errors><Error><Code>RequestLimitExceeded</Code></Error></Errors></Response>";
                    let reply = format!("HTTP/1.1 503 Service Unavailable\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                    let _ = socket.write_all(reply.as_bytes()).await;
                });
            }
        });
        (base, hits)
    }

    #[tokio::test]
    async fn throttling_waits_within_the_budget_then_gives_up() {
        let (base, hits) = always_throttled().await;
        let client = Client::for_tests(&base);
        let creds = json!({"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"});
        let ctx = Ctx::with_wait(&client, creds.as_object().unwrap(), Duration::from_millis(300)).unwrap();
        let api = Api { service: "ec2", version: "2016-11-15", action: "DescribeInstances", region: "eu-west-1" };
        let started = std::time::Instant::now();
        assert_eq!(ctx.query(&api, &[]).await.unwrap_err(), CollectError::RateLimited);
        let waited = started.elapsed();
        assert!(waited >= Duration::from_millis(300) && waited < Duration::from_secs(5), "{waited:?}");
        // first try, one wait that uses up the budget, second try, then rate_limited
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        // the budget is shared: the next call gives up after one try
        assert_eq!(ctx.query(&api, &[]).await.unwrap_err(), CollectError::RateLimited);
        assert_eq!(hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn write_actions_are_refused_before_sending() {
        let client = Client::new();
        let creds = json!({"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"});
        let ctx = Ctx::new(&client, creds.as_object().unwrap()).unwrap();
        let api = Api { service: "ec2", version: "2016-11-15", action: "TerminateInstances", region: "eu-west-1" };
        assert_eq!(ctx.query(&api, &[]).await.unwrap_err(), CollectError::InvalidInput);
        let api = Api { service: "ec2", version: "2016-11-15", action: "DescribeInstances", region: "evil.example/x" };
        assert_eq!(ctx.query(&api, &[]).await.unwrap_err(), CollectError::InvalidInput);
        let trail = ctx.json("cloudtrail", "x", "StopLogging", "eu-west-1", &json!({})).await;
        assert_eq!(trail.unwrap_err(), CollectError::InvalidInput);
        assert_eq!(ctx.s3(S3Op::GetBucketAcl, Some("../x"), "eu-west-1", &[]).await.unwrap_err(), CollectError::InvalidInput);
        assert_eq!(ctx.s3_account_block("evil.example/x", "eu-west-1").await.unwrap_err(), CollectError::InvalidInput);
    }
}
