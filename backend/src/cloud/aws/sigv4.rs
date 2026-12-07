// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! AWS Signature Version 4 (`AWS4-HMAC-SHA256`) with the `hmac` and `sha2` crates, no SDK.
//! Checked against the examples AWS publishes (General Reference and the SigV4 test suite).
//! The secret key only feeds the HMAC chain; it is never formatted into any string.

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use sha2::{Digest, Sha256};

const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// RFC 3986 encoding as SigV4 wants it: everything but `A-Z a-z 0-9 - _ . ~` is percent-encoded.
const AWS_ENCODE: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');

pub fn uri_encode(text: &str) -> String {
    utf8_percent_encode(text, AWS_ENCODE).to_string()
}

/// The canonical query string: each key and value encoded, sorted by key then value, joined by `&`.
/// The same string is sent on the wire, so what is signed is exactly what is requested.
pub fn canonical_query(params: &[(String, String)]) -> String {
    let mut encoded: Vec<(String, String)> = params.iter().map(|(k, v)| (uri_encode(k), uri_encode(v))).collect();
    encoded.sort();
    encoded.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&")
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// One request to sign. `path` is already the canonical (encoded) URI path; `headers` are the extra
/// headers to sign besides `host` and `x-amz-date` (names lower-case).
pub struct Request<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub query: &'a [(String, String)],
    pub headers: &'a [(&'a str, String)],
    pub payload: &'a [u8],
    pub region: &'a str,
    pub service: &'a str,
    pub now: DateTime<Utc>,
}

/// The access key pair (`access_key_id`, `secret_access_key`).
pub struct Keys<'a> {
    pub id: &'a str,
    pub secret: &'a str,
}

fn amz_date(now: DateTime<Utc>) -> String {
    now.format("%Y%m%dT%H%M%SZ").to_string()
}

/// All headers that get signed, sorted by name, values trimmed with inner spaces collapsed.
fn signed_header_list(req: &Request) -> Vec<(String, String)> {
    let mut all: Vec<(String, String)> = vec![("host".into(), req.host.to_string()), ("x-amz-date".into(), amz_date(req.now))];
    all.extend(req.headers.iter().map(|(n, v)| (n.to_ascii_lowercase(), v.split_whitespace().collect::<Vec<_>>().join(" "))));
    all.sort();
    all
}

pub fn canonical_request(req: &Request) -> String {
    let headers = signed_header_list(req);
    let canonical_headers: String = headers.iter().map(|(n, v)| format!("{n}:{v}\n")).collect();
    let signed: Vec<&str> = headers.iter().map(|(n, _)| n.as_str()).collect();
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req.method,
        req.path,
        canonical_query(req.query),
        canonical_headers,
        signed.join(";"),
        sha256_hex(req.payload)
    )
}

fn scope(req: &Request) -> String {
    format!("{}/{}/{}/aws4_request", req.now.format("%Y%m%d"), req.region, req.service)
}

pub fn string_to_sign(req: &Request) -> String {
    format!("{ALGORITHM}\n{}\n{}\n{}", amz_date(req.now), scope(req), sha256_hex(canonical_request(req).as_bytes()))
}

pub fn signing_key(secret: &str, req: &Request) -> Vec<u8> {
    let date = hmac(format!("AWS4{secret}").as_bytes(), req.now.format("%Y%m%d").to_string().as_bytes());
    let region = hmac(&date, req.region.as_bytes());
    let service = hmac(&region, req.service.as_bytes());
    hmac(&service, b"aws4_request")
}

pub fn signature(keys: &Keys, req: &Request) -> String {
    hex::encode(hmac(&signing_key(keys.secret, req), string_to_sign(req).as_bytes()))
}

/// The headers to add to the request: `x-amz-date` and `authorization` (the extra signed headers in
/// `req.headers` must be sent too, by the caller).
pub fn sign(keys: &Keys, req: &Request) -> Vec<(&'static str, String)> {
    let signed: Vec<String> = signed_header_list(req).into_iter().map(|(n, _)| n).collect();
    let authorization = format!(
        "{ALGORITHM} Credential={}/{}, SignedHeaders={}, Signature={}",
        keys.id,
        scope(req),
        signed.join(";"),
        signature(keys, req)
    );
    vec![("x-amz-date", amz_date(req.now)), ("authorization", authorization)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    // The example key pair of the AWS documentation and the SigV4 test suite.
    const KEYS: Keys = Keys { id: "AKIDEXAMPLE", secret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" };

    fn when() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2015, 8, 30, 12, 36, 0).unwrap()
    }

    fn q(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    /// General Reference, "Examples of the complete Signature Version 4 signing process": IAM ListUsers.
    #[test]
    fn iam_list_users_example() {
        let query = q(&[("Action", "ListUsers"), ("Version", "2010-05-08")]);
        let headers = [("content-type", "application/x-www-form-urlencoded; charset=utf-8".to_string())];
        let req = Request {
            method: "GET",
            host: "iam.amazonaws.com",
            path: "/",
            query: &query,
            headers: &headers,
            payload: b"",
            region: "us-east-1",
            service: "iam",
            now: when(),
        };
        assert_eq!(
            canonical_request(&req),
            "GET\n/\nAction=ListUsers&Version=2010-05-08\ncontent-type:application/x-www-form-urlencoded; charset=utf-8\n\
             host:iam.amazonaws.com\nx-amz-date:20150830T123600Z\n\ncontent-type;host;x-amz-date\n\
             e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(sha256_hex(canonical_request(&req).as_bytes()), "f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59");
        assert_eq!(
            string_to_sign(&req),
            "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/iam/aws4_request\n\
             f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59"
        );
        assert_eq!(hex::encode(signing_key(KEYS.secret, &req)), "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9");
        assert_eq!(signature(&KEYS, &req), "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7");
        let added = sign(&KEYS, &req);
        assert_eq!(added[0], ("x-amz-date", "20150830T123600Z".to_string()));
        assert_eq!(
            added[1].1,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    fn suite(method: &str, query: &[(String, String)]) -> String {
        let req = Request {
            method,
            host: "example.amazonaws.com",
            path: "/",
            query,
            headers: &[],
            payload: b"",
            region: "us-east-1",
            service: "service",
            now: when(),
        };
        signature(&KEYS, &req)
    }

    /// The SigV4 test suite: get-vanilla, get-vanilla-query-order-key-case, post-vanilla.
    #[test]
    fn test_suite_examples() {
        assert_eq!(suite("GET", &[]), "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31");
        assert_eq!(
            suite("GET", &q(&[("Param2", "value2"), ("Param1", "value1")])),
            "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"
        );
        assert_eq!(suite("POST", &[]), "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b");
    }

    #[test]
    fn query_values_are_encoded_and_sorted() {
        let query = q(&[("b", "x y/z"), ("a", "1+1=2"), ("Filter.1.Value.1", "~ok_-.")]);
        assert_eq!(canonical_query(&query), "Filter.1.Value.1=~ok_-.&a=1%2B1%3D2&b=x%20y%2Fz");
    }

    #[test]
    fn secret_never_in_headers() {
        let req = Request {
            method: "GET",
            host: "sts.us-east-1.amazonaws.com",
            path: "/",
            query: &[],
            headers: &[],
            payload: b"",
            region: "us-east-1",
            service: "sts",
            now: when(),
        };
        for (_, value) in sign(&KEYS, &req) {
            assert!(!value.contains(KEYS.secret));
        }
    }
}
