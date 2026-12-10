// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Cloud, part A (AWS), without any real AWS account: recorded AWS answers
//! (`tests/fixtures/cloud/aws/`) are served by a loopback mock through `cloud::http::Client::for_tests`.
//! Covers: every request is a signed GET of a read action (or one of the two CloudTrail read POSTs),
//! the credentials never leave in clear,
//! pagination (EC2 nextToken, IAM / RDS Marker), AccessDenied → not_checked, throttling waits then
//! goes on, DTD refused, oversize answers cut, the resource cap, and the normalisation of an open
//! security group, a public bucket, a public snapshot and a root account without MFA.

use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::Router;
use omnia_backend_rust::cloud::aws;
use omnia_backend_rust::cloud::http::{Client, AWS_JSON_READ_TARGETS, MAX_ANSWER_BYTES, TEST_HOST_HEADER};
use omnia_backend_rust::cloud::model::{Caps, Collection, CollectError, Credentials, Resource, KINDS};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const KEY_ID: &str = "AKIAIOSFODNN7EXAMPLE";
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/cloud/aws/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("missing fixture {path}"))
}

fn creds() -> Credentials {
    json!({"access_key_id": KEY_ID, "secret_access_key": SECRET}).as_object().unwrap().clone()
}

/// One request the mock received.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    host: String,
    path: String,
    query: Vec<(String, String)>,
    raw_query: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Seen {
    fn param(&self, name: &str) -> Option<&str> {
        self.query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    fn has(&self, name: &str) -> bool {
        self.query.iter().any(|(k, _)| k == name)
    }

    fn header(&self, name: &str) -> &str {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str()).unwrap_or("")
    }

    /// The CloudTrail operation of a JSON POST (`X-Amz-Target` suffix).
    fn operation(&self) -> &str {
        self.header("x-amz-target").rsplit('.').next().unwrap_or("")
    }
}

type Answer = (u16, String);
type Route = dyn Fn(&Seen) -> Answer + Send + Sync;

#[derive(Clone)]
struct Mock {
    seen: Arc<Mutex<Vec<Seen>>>,
    route: Arc<Route>,
}

async fn handle(State(mock): State<Mock>, method: Method, uri: Uri, headers: HeaderMap, body: axum::body::Bytes) -> impl IntoResponse {
    let raw_query = uri.query().unwrap_or("").to_string();
    let seen = Seen {
        method: method.to_string(),
        host: headers.get(TEST_HOST_HEADER).and_then(|v| v.to_str().ok()).unwrap_or("").to_string(),
        path: uri.path().to_string(),
        query: url::form_urlencoded::parse(raw_query.as_bytes()).into_owned().collect(),
        raw_query,
        headers: headers.iter().map(|(n, v)| (n.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect(),
        body: String::from_utf8_lossy(&body).into_owned(),
    };
    let (status, body) = (mock.route)(&seen);
    mock.seen.lock().unwrap().push(seen);
    (StatusCode::from_u16(status).unwrap(), body)
}

/// Starts the mock; returns the client pointed at it and the log of requests.
async fn start(route: impl Fn(&Seen) -> Answer + Send + Sync + 'static) -> (Client, Arc<Mutex<Vec<Seen>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mock = Mock { seen: seen.clone(), route: Arc::new(route) };
    let app = Router::new().fallback(handle).with_state(mock);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (Client::for_tests(&base), seen)
}

fn ok(name: &str) -> Answer {
    (200, fixture(name))
}

/// The whole recorded account: one enabled region (eu-west-1), STS, IAM, S3, EC2, RDS, CloudTrail.
/// `DescribeVolumes` is refused, `DescribeAddresses` is throttled once; `account_block` answers the
/// account-level S3 public access block.
fn account_route(throttled: Arc<AtomicUsize>, account_block: Answer) -> impl Fn(&Seen) -> Answer + Send + Sync + 'static {
    move |s: &Seen| {
        if s.host.starts_with("s3.") || s.host.contains(".s3.") {
            return s3_route(s);
        }
        if s.host == "123456789012.s3-control.us-east-1.amazonaws.com" && s.path == "/v20180820/configuration/publicAccessBlock" {
            return account_block.clone();
        }
        if s.host.starts_with("cloudtrail.") {
            return cloudtrail_route(s);
        }
        let action = s.param("Action").unwrap_or("");
        match (s.host.as_str(), action) {
            ("sts.us-east-1.amazonaws.com", "GetCallerIdentity") => ok("sts_get_caller_identity.xml"),
            ("ec2.us-east-1.amazonaws.com", "DescribeRegions") => ok("ec2_describe_regions.xml"),
            ("iam.amazonaws.com", "GetAccountSummary") => ok("iam_get_account_summary.xml"),
            ("iam.amazonaws.com", "ListUsers") => match s.param("Marker") {
                None => ok("iam_list_users_page1.xml"),
                Some("users-page-2") => ok("iam_list_users_page2.xml"),
                Some(_) => (400, String::new()),
            },
            ("iam.amazonaws.com", "ListAccessKeys") => match s.param("UserName") {
                Some("alice") => ok("iam_list_access_keys_alice.xml"),
                Some("bob") => ok("iam_list_access_keys_bob.xml"),
                _ => (400, String::new()),
            },
            ("iam.amazonaws.com", "GetAccessKeyLastUsed") => match s.param("AccessKeyId") {
                Some("AKIAEXAMPLEALICE0001") => ok("iam_get_access_key_last_used_alice.xml"),
                _ => ok("iam_get_access_key_last_used_never.xml"),
            },
            ("ec2.eu-west-1.amazonaws.com", "DescribeInstances") => match s.param("NextToken") {
                None => ok("ec2_describe_instances_page1.xml"),
                Some("page-2-token/+=") => ok("ec2_describe_instances_page2.xml"),
                Some(_) => (400, String::new()),
            },
            ("ec2.eu-west-1.amazonaws.com", "DescribeNetworkInterfaces") => ok("ec2_describe_network_interfaces.xml"),
            ("ec2.eu-west-1.amazonaws.com", "DescribeSecurityGroups") => ok("ec2_describe_security_groups.xml"),
            ("ec2.eu-west-1.amazonaws.com", "DescribeVolumes") => (403, fixture("error_ec2_unauthorized.xml")),
            ("ec2.eu-west-1.amazonaws.com", "DescribeSnapshots") => ok("ec2_describe_snapshots.xml"),
            ("ec2.eu-west-1.amazonaws.com", "DescribeSnapshotAttribute") => match s.param("SnapshotId") {
                Some("snap-0public000000001") => ok("ec2_snapshot_attribute_public.xml"),
                _ => ok("ec2_snapshot_attribute_private.xml"),
            },
            ("ec2.eu-west-1.amazonaws.com", "DescribeAddresses") => {
                if throttled.fetch_add(1, Ordering::SeqCst) == 0 {
                    (503, fixture("error_query_throttling.xml"))
                } else {
                    ok("ec2_describe_addresses.xml")
                }
            }
            ("rds.eu-west-1.amazonaws.com", "DescribeDBInstances") => match s.param("Marker") {
                None => ok("rds_describe_db_instances_page1.xml"),
                Some("rds-page-2") => ok("rds_describe_db_instances_page2.xml"),
                Some(_) => (400, String::new()),
            },
            _ => (400, "<ErrorResponse><Error><Code>InvalidAction</Code></Error></ErrorResponse>".to_string()),
        }
    }
}

/// The org trail (multi-region, home us-east-1) is logging, the eu-only trail is stopped.
fn cloudtrail_route(s: &Seen) -> Answer {
    let body: Value = serde_json::from_str(&s.body).unwrap_or(Value::Null);
    match (s.host.as_str(), s.operation()) {
        ("cloudtrail.eu-west-1.amazonaws.com", "DescribeTrails") if body == json!({"includeShadowTrails": true}) => ok("cloudtrail_describe_trails.json"),
        ("cloudtrail.us-east-1.amazonaws.com", "GetTrailStatus") if body["Name"] == "arn:aws:cloudtrail:us-east-1:123456789012:trail/org-trail" => {
            ok("cloudtrail_get_trail_status_logging.json")
        }
        ("cloudtrail.eu-west-1.amazonaws.com", "GetTrailStatus") if body["Name"] == "arn:aws:cloudtrail:eu-west-1:123456789012:trail/eu-only" => {
            ok("cloudtrail_get_trail_status_stopped.json")
        }
        _ => (400, r#"{"__type":"InvalidParameterCombinationException"}"#.to_string()),
    }
}

fn s3_route(s: &Seen) -> Answer {
    let sub = |name: &str| s.has(name);
    match (s.host.as_str(), s.path.as_str()) {
        ("s3.us-east-1.amazonaws.com", "/") if s.param("max-buckets") == Some("1000") => ok("s3_list_buckets.xml"),
        ("s3.amazonaws.com", "/legacy-bucket") if sub("location") => ok("s3_bucket_location_eu.xml"),
        ("public-site.s3.eu-west-1.amazonaws.com", "/") => {
            if sub("policyStatus") {
                ok("s3_policy_status_public.xml")
            } else if sub("publicAccessBlock") {
                (404, fixture("error_s3_no_public_access_block.xml"))
            } else if sub("acl") {
                ok("s3_acl_owner_only.xml")
            } else if sub("encryption") {
                ok("s3_bucket_encryption.xml")
            } else {
                (400, String::new())
            }
        }
        ("s3.eu-west-1.amazonaws.com", "/private.logs.example") => {
            if sub("policyStatus") {
                (404, fixture("error_s3_no_such_bucket_policy.xml"))
            } else if sub("publicAccessBlock") {
                ok("s3_public_access_block_all.xml")
            } else if sub("encryption") {
                (404, fixture("error_s3_no_encryption.xml"))
            } else {
                (400, String::new()) // the ACL is not asked: the access block ignores public ACLs
            }
        }
        ("legacy-bucket.s3.eu-west-1.amazonaws.com", "/") => {
            if sub("policyStatus") {
                (403, fixture("error_s3_access_denied.xml"))
            } else if sub("publicAccessBlock") {
                (404, fixture("error_s3_no_public_access_block.xml"))
            } else if sub("acl") {
                ok("s3_acl_owner_only.xml")
            } else if sub("encryption") {
                ok("s3_bucket_encryption.xml")
            } else {
                (400, String::new())
            }
        }
        _ => (400, "<Error><Code>InvalidRequest</Code></Error>".to_string()),
    }
}

fn find<'a>(collection: &'a Collection, kind: &str, id: &str) -> &'a Resource {
    collection
        .resources
        .iter()
        .find(|r| r.kind == kind && r.provider_id == id)
        .unwrap_or_else(|| panic!("no {kind} {id} in {:?}", collection.resources.iter().map(|r| (&r.kind, &r.provider_id)).collect::<Vec<_>>()))
}

fn not_checked(collection: &Collection) -> HashMap<&str, CollectError> {
    collection.not_checked.iter().map(|(api, code)| (api.as_str(), *code)).collect()
}

const S3_SUBRESOURCES: [&str; 5] = ["policyStatus", "publicAccessBlock", "acl", "encryption", "location"];
const S3_LIST_PARAMS: [&str; 2] = ["max-buckets", "continuation-token"];

/// Every request is a GET of a read action, or a POST of one of the two CloudTrail reads; all signed
/// with SigV4, without the secret anywhere.
fn assert_all_reads(seen: &[Seen]) {
    assert!(!seen.is_empty());
    for s in seen {
        assert!(s.host.ends_with(".amazonaws.com"), "{s:?}");
        assert!(s.method == "GET" || s.method == "POST", "{s:?}");
        if s.method == "POST" {
            // the only POSTs: the two CloudTrail read operations
            assert!(s.host.starts_with("cloudtrail."), "POST to another service: {s:?}");
            assert!(AWS_JSON_READ_TARGETS.contains(&s.header("x-amz-target")), "POST of another operation: {s:?}");
            assert!(["DescribeTrails", "GetTrailStatus"].contains(&s.operation()));
            assert_eq!((s.path.as_str(), s.raw_query.as_str()), ("/", ""));
            assert_eq!(s.header("content-type"), "application/x-amz-json-1.1");
            assert!(s.header("authorization").contains("SignedHeaders=content-type;host;x-amz-date;x-amz-target,"), "{s:?}");
        } else if s.host.contains(".s3-control.") {
            assert_eq!((s.path.as_str(), s.raw_query.as_str()), ("/v20180820/configuration/publicAccessBlock", ""), "{s:?}");
            assert_eq!(s.header("x-amz-account-id"), "123456789012");
            assert!(s.header("authorization").contains("SignedHeaders=host;x-amz-account-id;x-amz-content-sha256;x-amz-date,"), "{s:?}");
        } else if s.host.starts_with("s3.") || s.host.contains(".s3.") {
            let keys: Vec<&str> = s.query.iter().map(|(k, _)| k.as_str()).collect();
            let listing = s.path == "/" && keys.iter().all(|k| S3_LIST_PARAMS.contains(k)) && !keys.is_empty();
            let one_subresource = keys.len() == 1 && S3_SUBRESOURCES.contains(&keys[0]);
            assert!(listing || one_subresource, "S3 request is not a known read: {s:?}");
            assert_eq!(s.header("x-amz-content-sha256"), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        } else {
            let action = s.param("Action").unwrap_or("");
            assert!(
                ["Describe", "List", "Get"].iter().any(|p| action.starts_with(p)),
                "not a read action: {action} ({s:?})"
            );
            assert_eq!(s.query.iter().filter(|(k, _)| k == "Action").count(), 1);
        }
        let auth = s.header("authorization");
        assert!(auth.starts_with(&format!("AWS4-HMAC-SHA256 Credential={KEY_ID}/")), "{auth}");
        assert!(auth.contains("SignedHeaders=") && auth.contains("host;") && auth.contains(", Signature="), "{auth}");
        assert_eq!(s.header("x-amz-date").len(), 16);
        let everything = format!("{} {} {:?}", s.path, s.raw_query, s.headers);
        assert!(!everything.contains(SECRET) && !everything.contains("wJalrXUtnFEMI"), "secret sent: {s:?}");
    }
}

#[tokio::test]
async fn whole_account_is_read_and_normalised() {
    let throttled = Arc::new(AtomicUsize::new(0));
    let not_set = (404, fixture("error_s3_no_public_access_block.xml"));
    let (client, seen) = start(account_route(throttled.clone(), not_set)).await;
    let collection = aws::collect(&client, &creds(), &json!({"regions": []}), &Caps::for_profile(false)).await;
    let seen = seen.lock().unwrap().clone();
    assert_all_reads(&seen);

    // only opted-in regions are read: nothing goes to af-south-1
    assert!(seen.iter().all(|s| !s.host.contains("af-south-1")));
    // the throttled call was retried once
    assert_eq!(throttled.load(Ordering::SeqCst), 2);

    for resource in &collection.resources {
        assert!(KINDS.contains(&resource.kind.as_str()), "{resource:?}");
    }
    let count = |kind: &str| collection.resources.iter().filter(|r| r.kind == kind).count();
    assert_eq!(count("vm"), 2, "both instance pages");
    assert_eq!(count("key"), 2, "both user pages");
    assert_eq!(count("database"), 2, "both RDS pages");
    assert_eq!(count("firewall"), 3);
    assert_eq!(count("snapshot"), 2);
    assert_eq!(count("public_ip"), 2);
    assert_eq!(count("bucket"), 3);
    assert_eq!(count("account"), 1);
    assert_eq!(count("disk"), 0, "volumes were refused");
    assert_eq!(count("audit_log"), 1);

    // missing permissions and unreachable parts are "not checked", the rest went on
    let missing = not_checked(&collection);
    assert_eq!(missing.get("ec2:DescribeVolumes@eu-west-1"), Some(&CollectError::PermissionDenied));
    assert_eq!(missing.get("s3:GetBucketPolicyStatus"), Some(&CollectError::PermissionDenied));
    assert!(!missing.contains_key("ec2:DescribeAddresses@eu-west-1"), "throttling once is not a failure");
    assert_eq!(missing.len(), 2, "{missing:?}");

    // CloudTrail: two POSTs of read operations reached the mock, the account has a logging multi-region trail
    let posts: Vec<&Seen> = seen.iter().filter(|s| s.method == "POST").collect();
    assert_eq!(posts.iter().map(|s| (s.host.as_str(), s.operation())).collect::<Vec<_>>(), vec![
        ("cloudtrail.eu-west-1.amazonaws.com", "DescribeTrails"),
        ("cloudtrail.us-east-1.amazonaws.com", "GetTrailStatus"),
        ("cloudtrail.eu-west-1.amazonaws.com", "GetTrailStatus"),
    ]);
    let trail = find(&collection, "audit_log", "cloudtrail:123456789012");
    assert_eq!((trail.region.as_str(), trail.name.as_str()), ("global", "CloudTrail"));
    assert_eq!(trail.data, json!({"enabled": true, "all_regions": true, "trails": 2}));
    // the account-level public access block was asked once, on S3 Control
    assert_eq!(seen.iter().filter(|s| s.host.contains(".s3-control.")).count(), 1);

    // a VM: cleaned name (bidi and newline gone), its public and private addresses, its security group
    let web = find(&collection, "vm", "i-0a1b2c3d4e5f60001");
    assert_eq!(web.name, "web -01 prod");
    assert_eq!(web.region, "eu-west-1");
    assert_eq!(
        web.data,
        json!({
            "state": "running", "instance_type": "t3.small", "image": "ami-0abcdef1234567890", "os": "Linux/UNIX",
            "public_ips": ["203.0.113.10", "2001:db8:1234::10"], "private_ips": ["10.0.1.10", "10.0.1.11"],
            "hostname": "ip-10-0-1-10.eu-west-1.compute.internal", "firewall_ids": ["sg-0web000000000001"]
        })
    );
    let stopped = find(&collection, "vm", "i-0a1b2c3d4e5f60002");
    assert_eq!(stopped.data["public_ips"], json!([]));
    assert_eq!(stopped.data["os"], "Windows");

    // an open security group: SSH from the whole Internet, attached to the VM
    let web_sg = find(&collection, "firewall", "sg-0web000000000001");
    assert_eq!(web_sg.name, "web");
    assert_eq!(
        web_sg.data,
        json!({
            "rules": [
                {"direction": "in", "protocol": "tcp", "port_from": 22, "port_to": 22, "sources": ["0.0.0.0/0"]},
                {"direction": "in", "protocol": "tcp", "port_from": 443, "port_to": 443, "sources": ["0.0.0.0/0", "::/0"]},
                {"direction": "out", "protocol": "all", "port_from": 0, "port_to": 65535, "sources": ["0.0.0.0/0"]}
            ],
            "attached_to": ["i-0a1b2c3d4e5f60001"]
        })
    );
    // a group used by an instance and by the database's interface; sources = another group, a prefix list
    let db_sg = find(&collection, "firewall", "sg-0db0000000000002");
    assert_eq!(db_sg.data["attached_to"], json!(["i-0a1b2c3d4e5f60002", "eni-0rds00000000009"]));
    assert_eq!(db_sg.data["rules"][0]["sources"], json!(["pl-0123456789abcdef0", "sg-0web000000000001"]));
    // every protocol from ::/0, attached to nothing
    let old = find(&collection, "firewall", "sg-0old0000000000003");
    assert_eq!(old.data["rules"], json!([{"direction": "in", "protocol": "all", "port_from": 0, "port_to": 65535, "sources": ["::/0"]}]));
    assert_eq!(old.data["attached_to"], json!([]));

    // snapshots: public through createVolumePermission group "all"
    assert_eq!(find(&collection, "snapshot", "snap-0public000000001").data, json!({"encrypted": false, "public": true}));
    let private = find(&collection, "snapshot", "snap-0private00000002");
    assert_eq!((private.name.as_str(), &private.data), ("nightly db", &json!({"encrypted": true, "public": false})));

    // Elastic IPs
    assert_eq!(find(&collection, "public_ip", "eipalloc-0a1b2c3d4e5f60001").data, json!({"ip": "203.0.113.10", "attached_to": "i-0a1b2c3d4e5f60001"}));
    assert_eq!(find(&collection, "public_ip", "eipalloc-0a1b2c3d4e5f60002").data, json!({"ip": "198.51.100.77", "attached_to": null}));

    // buckets: public by policy; private with the full access block but unencrypted; unknown when the
    // policy cannot be read (never "fine")
    let public = find(&collection, "bucket", "public-site");
    assert_eq!((public.region.as_str(), &public.data), ("eu-west-1", &json!({"public": true, "encrypted": true})));
    assert_eq!(find(&collection, "bucket", "private.logs.example").data, json!({"public": false, "encrypted": false}));
    let legacy = find(&collection, "bucket", "legacy-bucket");
    assert_eq!((legacy.region.as_str(), &legacy.data), ("eu-west-1", &json!({"public": null, "encrypted": true})));

    // the account: root without MFA and with access keys
    let account = find(&collection, "account", "123456789012");
    assert_eq!((account.region.as_str(), &account.data), ("global", &json!({"root_mfa": false, "root_keys": 1})));

    // access keys: an old active key used in January, an inactive key never used
    let alice = find(&collection, "key", "AKIAEXAMPLEALICE0001");
    assert_eq!((alice.name.as_str(), &alice.data["owner"], &alice.data["is_root"], &alice.data["active"]), ("alice", &json!("alice"), &json!(false), &json!(true)));
    assert!(alice.data["age_days"].as_i64().unwrap() > 1_700);
    assert!(alice.data["last_used_days"].as_i64().unwrap() > 290);
    let bob = find(&collection, "key", "AKIAEXAMPLEBOB000002");
    assert_eq!((&bob.data["active"], &bob.data["last_used_days"]), (&json!(false), &Value::Null));

    // databases
    assert_eq!(
        find(&collection, "database", "arn:aws:rds:eu-west-1:123456789012:db:shop-db").data,
        json!({"engine": "postgres", "public": true, "encrypted": false, "authorized_networks": []})
    );
    assert_eq!(find(&collection, "database", "arn:aws:rds:eu-west-1:123456789012:db:reports-db").name, "reports-db");

    // only normalised fields are kept: no request id, owner id or message of the raw answers
    let stored = serde_json::to_string(&collection.resources).unwrap();
    for raw in ["RequestId", "requestId", "75aa57f09aa0", "shared by mistake", "ownerId", "AIDACKCEVSQ6C2EXAMPLE"] {
        assert!(!stored.contains(raw), "{raw} kept");
    }
}

#[tokio::test]
async fn configured_regions_skip_describe_regions() {
    let (client, seen) = start(|s: &Seen| match s.param("Action") {
        Some("GetCallerIdentity") if s.host == "sts.eu-west-1.amazonaws.com" => ok("sts_get_caller_identity.xml"),
        _ => (403, fixture("error_ec2_unauthorized.xml")),
    })
    .await;
    let collection = aws::collect(&client, &creds(), &json!({"regions": ["eu-west-1"]}), &Caps::for_profile(false)).await;
    let seen = seen.lock().unwrap().clone();
    assert_all_reads(&seen);
    assert!(seen.iter().all(|s| s.param("Action") != Some("DescribeRegions")));
    assert!(seen.iter().all(|s| !s.host.contains("us-east-") || s.host.starts_with("s3.") || s.host == "s3.amazonaws.com"));
    // everything refused: each API is "not checked", the account itself still appears with nulls
    let missing = not_checked(&collection);
    for api in ["iam:GetAccountSummary", "iam:ListUsers", "s3:ListBuckets", "ec2:DescribeInstances@eu-west-1", "rds:DescribeDBInstances@eu-west-1"] {
        assert_eq!(missing.get(api), Some(&CollectError::PermissionDenied), "{api}: {missing:?}");
    }
    assert_eq!(collection.resources.len(), 1);
    assert_eq!(collection.resources[0].data, json!({"root_mfa": null, "root_keys": null}));
}

#[tokio::test]
async fn test_call_is_one_identity_read() {
    let (client, seen) = start(|s: &Seen| match s.param("Action") {
        Some("GetCallerIdentity") => ok("sts_get_caller_identity.xml"),
        _ => (400, String::new()),
    })
    .await;
    assert_eq!(aws::test(&client, &creds(), &json!({})).await, Ok(()));
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].host, "sts.us-east-1.amazonaws.com");
    assert_eq!(seen[0].param("Version"), Some("2011-06-15"));
    assert_all_reads(&seen);
}

#[tokio::test]
async fn refused_credentials_give_auth_failed_without_echo() {
    let (client, _) = start(|_: &Seen| (403, fixture("error_invalid_client_token.xml"))).await;
    assert_eq!(aws::test(&client, &creds(), &json!({})).await, Err(CollectError::AuthFailed));
    let collection = aws::collect(&client, &creds(), &json!({}), &Caps::for_profile(false)).await;
    assert!(collection.resources.is_empty());
    assert_eq!(collection.not_checked, vec![("sts:GetCallerIdentity".to_string(), CollectError::AuthFailed)]);
}

#[tokio::test]
async fn malformed_credentials_or_config_send_nothing() {
    let (client, seen) = start(|_: &Seen| ok("sts_get_caller_identity.xml")).await;
    let bad_creds = json!({"access_key_id": "not a key", "secret_access_key": SECRET}).as_object().unwrap().clone();
    assert_eq!(aws::test(&client, &bad_creds, &json!({})).await, Err(CollectError::InvalidInput));
    assert_eq!(aws::test(&client, &Credentials::new(), &json!({})).await, Err(CollectError::InvalidInput));
    assert_eq!(aws::test(&client, &creds(), &json!({"regions": ["evil.example.com/x"]})).await, Err(CollectError::InvalidInput));
    let collection = aws::collect(&client, &creds(), &json!({"regions": "eu-west-1"}), &Caps::for_profile(false)).await;
    assert_eq!(collection.not_checked, vec![("config:regions".to_string(), CollectError::InvalidInput)]);
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn dtd_is_refused() {
    let bomb = r#"<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]>
<GetCallerIdentityResponse><GetCallerIdentityResult><Account>&lol2;</Account></GetCallerIdentityResult></GetCallerIdentityResponse>"#;
    let (client, _) = start(move |_: &Seen| (200, bomb.to_string())).await;
    assert_eq!(aws::test(&client, &creds(), &json!({})).await, Err(CollectError::BadAnswer));

    // a DTD in one API's answer: that API is not checked, the others go on
    let (client, _) = start(|s: &Seen| match s.param("Action") {
        Some("GetCallerIdentity") => ok("sts_get_caller_identity.xml"),
        Some("DescribeSecurityGroups") => (200, format!("<!DOCTYPE x SYSTEM \"http://evil.example/x.dtd\">{}", fixture("ec2_describe_security_groups.xml").replace("<?xml version=\"1.0\" encoding=\"UTF-8\"?>", ""))),
        Some("DescribeAddresses") => ok("ec2_describe_addresses.xml"),
        _ => (403, fixture("error_ec2_unauthorized.xml")),
    })
    .await;
    let collection = aws::collect(&client, &creds(), &json!({"regions": ["eu-west-1"]}), &Caps::for_profile(false)).await;
    assert_eq!(not_checked(&collection).get("ec2:DescribeSecurityGroups@eu-west-1"), Some(&CollectError::BadAnswer));
    assert!(collection.resources.iter().all(|r| r.kind != "firewall"));
    assert_eq!(collection.resources.iter().filter(|r| r.kind == "public_ip").count(), 2);
}

#[tokio::test]
async fn oversize_answer_is_cut() {
    let (client, _) = start(|s: &Seen| match s.param("Action") {
        Some("GetCallerIdentity") => ok("sts_get_caller_identity.xml"),
        Some("DescribeInstances") => {
            let padding = " ".repeat(MAX_ANSWER_BYTES + 1);
            (200, format!("<DescribeInstancesResponse>{padding}</DescribeInstancesResponse>"))
        }
        _ => (403, fixture("error_ec2_unauthorized.xml")),
    })
    .await;
    let collection = aws::collect(&client, &creds(), &json!({"regions": ["eu-west-1"]}), &Caps::for_profile(false)).await;
    assert_eq!(not_checked(&collection).get("ec2:DescribeInstances@eu-west-1"), Some(&CollectError::BadAnswer));
    assert!(collection.resources.iter().all(|r| r.kind != "vm"));
}

#[tokio::test]
async fn resource_cap_stops_reading() {
    let throttled = Arc::new(AtomicUsize::new(1)); // no throttling in this run
    let (client, seen) = start(account_route(throttled, (404, String::new()))).await;
    let caps = Caps { max_resources: 1 };
    let collection = aws::collect(&client, &creds(), &json!({}), &caps).await;
    assert_eq!(collection.resources.len(), 1);
    assert_eq!(collection.resources[0].kind, "account");
    let seen = seen.lock().unwrap().clone();
    // the cap was reached with the account: no second page, no keys, buckets or regional reads
    assert!(seen.iter().all(|s| s.param("Marker") != Some("users-page-2")), "paged past the cap");
    for action in ["ListAccessKeys", "DescribeInstances", "DescribeDBInstances"] {
        assert!(seen.iter().all(|s| s.param("Action") != Some(action)), "{action} asked past the cap");
    }
    assert!(seen.iter().all(|s| !s.host.starts_with("s3.")));
}

#[tokio::test]
async fn hostile_values_are_cleaned_and_capped() {
    let long_name = "x".repeat(5_000);
    let page = fixture("ec2_describe_instances_page2.xml")
        .replace("<platformDetails>Windows</platformDetails>", &format!("<platformDetails>&lt;script&gt;alert(1)&lt;/script&gt;\u{0007}</platformDetails><tagSet><item><key>Name</key><value>{long_name}</value></item></tagSet>"));
    let (client, _) = start(move |s: &Seen| match s.param("Action") {
        Some("GetCallerIdentity") => ok("sts_get_caller_identity.xml"),
        Some("DescribeInstances") => (200, page.clone()),
        _ => (403, fixture("error_ec2_unauthorized.xml")),
    })
    .await;
    let collection = aws::collect(&client, &creds(), &json!({"regions": ["eu-west-1"]}), &Caps::for_profile(false)).await;
    let vm = find(&collection, "vm", "i-0a1b2c3d4e5f60002");
    assert_eq!(vm.name.chars().count(), omnia_backend_rust::cloud::model::MAX_TEXT_CHARS);
    // stored as text (escaped where rendered), control characters gone
    assert_eq!(vm.data["os"], "<script>alert(1)</script>");
}

/// The bucket "public-site" is public by policy and has no bucket-level block.
async fn public_site_with_account_block(account_block: Answer) -> (Collection, Vec<Seen>) {
    let throttled = Arc::new(AtomicUsize::new(1)); // no throttling in this run
    let (client, seen) = start(account_route(throttled, account_block)).await;
    let collection = aws::collect(&client, &creds(), &json!({}), &Caps::for_profile(false)).await;
    let seen = seen.lock().unwrap().clone();
    assert_all_reads(&seen);
    (collection, seen)
}

#[tokio::test]
async fn account_level_block_protects_buckets() {
    let (collection, seen) = public_site_with_account_block(ok("s3_public_access_block_all.xml")).await;
    assert_eq!(find(&collection, "bucket", "public-site").data, json!({"public": false, "encrypted": true}));
    // public ACLs are ignored account-wide: no bucket ACL is asked
    assert!(seen.iter().all(|s| !s.has("acl")));
    // the legacy bucket's unreadable policy no longer matters: the account restricts public policies
    assert_eq!(find(&collection, "bucket", "legacy-bucket").data, json!({"public": false, "encrypted": true}));
    assert!(!not_checked(&collection).contains_key("s3control:GetPublicAccessBlock"));
}

#[tokio::test]
async fn account_level_block_denied_or_absent_keeps_the_bucket_view() {
    let (collection, _) = public_site_with_account_block((403, fixture("error_s3_access_denied.xml"))).await;
    assert_eq!(find(&collection, "bucket", "public-site").data, json!({"public": true, "encrypted": true}));
    assert_eq!(not_checked(&collection).get("s3control:GetPublicAccessBlock"), Some(&CollectError::PermissionDenied));

    let (collection, _) = public_site_with_account_block((404, fixture("error_s3_no_public_access_block.xml"))).await;
    assert_eq!(find(&collection, "bucket", "public-site").data, json!({"public": true, "encrypted": true}));
    assert!(!not_checked(&collection).contains_key("s3control:GetPublicAccessBlock"));
}
