// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The only HTTP client of Omnia Cloud. It reaches only the official API hosts of the four providers,
//! over HTTPS, without redirects or proxies, with every answer size- and time-capped. Read calls are
//! GETs; the only POSTs are the OAuth2 token request of Azure and Google (`post_form`, token paths only)
//! and the two CloudTrail read operations, which AWS offers only as JSON POSTs (`post_aws_json`).
//! Tests point it at a loopback mock with `Client::for_tests` (never reachable from routes or settings).

use super::model::CollectError;
use std::time::Duration;

/// Hosts a cloud call may reach (exact names, or `.suffix` for a whole domain).
pub const ALLOWED_HOSTS: [&str; 6] = [".amazonaws.com", "login.microsoftonline.com", "management.azure.com", "oauth2.googleapis.com", ".googleapis.com", "api.hetzner.cloud"];
/// OAuth2 token endpoints, the only targets of `post_form`.
const TOKEN_URLS: [(&str, &str); 2] = [("login.microsoftonline.com", "/oauth2/v2.0/token"), ("oauth2.googleapis.com", "/token")];
/// AWS JSON-protocol read operations (CloudTrail), the only POSTs to an AWS host (`post_aws_json`).
pub const AWS_JSON_READ_TARGETS: [&str; 2] = [
    "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.DescribeTrails",
    "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.GetTrailStatus",
];
/// Largest answer read, in bytes (a page of instances or buckets fits easily).
pub const MAX_ANSWER_BYTES: usize = 8 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// Header carrying the real host to the loopback mock in tests.
pub const TEST_HOST_HEADER: &str = "x-omnia-test-host";

/// One answer: status, the headers a provider needs (lower-case names), and the body (capped).
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Answer {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

pub struct Client {
    inner: reqwest::Client,
    /// `Some("http://127.0.0.1:<port>")` in tests: scheme and host are swapped for it.
    test_base: Option<String>,
}

/// True when `host` is one of the official API hosts.
pub fn host_allowed(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    ALLOWED_HOSTS.iter().any(|allowed| match allowed.strip_prefix('.') {
        Some(domain) => host.ends_with(&format!(".{domain}")) && host.len() > domain.len() + 1,
        None => host == *allowed,
    })
}

fn build(https_only: bool) -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .https_only(https_only)
        .timeout(TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .pool_max_idle_per_host(0)
        .user_agent(concat!("Omnia-Network/", env!("CARGO_PKG_VERSION"), " cloud-read-only"))
        .build()
        .expect("reqwest client")
}

impl Client {
    pub fn new() -> Self {
        Self { inner: build(true), test_base: None }
    }

    /// A client whose calls go to a loopback mock (`http://127.0.0.1:<port>`); the real host travels in
    /// `TEST_HOST_HEADER`. The allow list still applies to the real URL. Panics on a non-loopback base.
    #[doc(hidden)]
    pub fn for_tests(base: &str) -> Self {
        assert!(base.starts_with("http://127.0.0.1:") || base.starts_with("http://[::1]:"), "test base must be loopback");
        Self { inner: build(false), test_base: Some(base.trim_end_matches('/').to_string()) }
    }

    /// Checks the URL and returns (the URL actually called, the real host).
    fn target(&self, url: &str) -> Result<(String, String), CollectError> {
        let parsed = reqwest::Url::parse(url).map_err(|_| CollectError::InvalidInput)?;
        let host = parsed.host_str().ok_or(CollectError::InvalidInput)?.to_string();
        if parsed.scheme() != "https" || !host_allowed(&host) || parsed.port().is_some() || !parsed.username().is_empty() {
            return Err(CollectError::NotAllowedHost);
        }
        let called = match &self.test_base {
            Some(base) => format!("{base}{}{}", parsed.path(), parsed.query().map(|q| format!("?{q}")).unwrap_or_default()),
            None => url.to_string(),
        };
        Ok((called, host))
    }

    /// A read call (GET) to an official API host.
    pub async fn get(&self, url: &str, headers: &[(&str, String)]) -> Result<Answer, CollectError> {
        let (called, host) = self.target(url)?;
        let mut request = self.inner.get(called);
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        self.send(request, &host).await
    }

    /// The OAuth2 token request (form POST), allowed only to the Azure and Google token endpoints.
    pub async fn post_form(&self, url: &str, form: &[(&str, &str)]) -> Result<Answer, CollectError> {
        let parsed = reqwest::Url::parse(url).map_err(|_| CollectError::InvalidInput)?;
        let host = parsed.host_str().unwrap_or_default();
        let is_token = TOKEN_URLS.iter().any(|(h, suffix)| host == *h && parsed.path().ends_with(suffix));
        if !is_token {
            return Err(CollectError::NotAllowedHost);
        }
        let (called, host) = self.target(url)?;
        self.send(self.inner.post(called).form(form), &host).await
    }

    /// An AWS JSON-protocol read (POST with `X-Amz-Target`), allowed only to `*.amazonaws.com` and only
    /// for the operations in `AWS_JSON_READ_TARGETS`.
    pub async fn post_aws_json(&self, url: &str, headers: &[(&str, String)], body: Vec<u8>) -> Result<Answer, CollectError> {
        let target = headers.iter().find(|(n, _)| n.eq_ignore_ascii_case("x-amz-target")).map(|(_, v)| v.as_str()).unwrap_or("");
        let host = reqwest::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_ascii_lowercase)).unwrap_or_default();
        if !AWS_JSON_READ_TARGETS.contains(&target) || !host.ends_with(".amazonaws.com") {
            return Err(CollectError::NotAllowedHost);
        }
        let (called, host) = self.target(url)?;
        let mut request = self.inner.post(called).body(body);
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        self.send(request, &host).await
    }

    async fn send(&self, request: reqwest::RequestBuilder, host: &str) -> Result<Answer, CollectError> {
        let request = if self.test_base.is_some() { request.header(TEST_HOST_HEADER, host) } else { request };
        let mut response = request.send().await.map_err(|_| CollectError::Network)?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .filter_map(|(n, v)| v.to_str().ok().map(|v| (n.as_str().to_ascii_lowercase(), v.chars().take(512).collect())))
            .collect();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| CollectError::Network)? {
            if body.len() + chunk.len() > MAX_ANSWER_BYTES {
                return Err(CollectError::BadAnswer);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Answer { status, headers, body })
    }
}

/// Host and path parts of the one Google read that is a POST: the project IAM policy (audit config).
const GCP_IAM_READ_HOST: &str = "cloudresourcemanager.googleapis.com";
const GCP_IAM_READ_PREFIX: &str = "/v1/projects/";
const GCP_IAM_READ_SUFFIX: &str = ":getIamPolicy";

/// True only for `https://cloudresourcemanager.googleapis.com/v1/projects/<project id>:getIamPolicy`
/// (no query or fragment; project ids: lower-case letters, digits, `-`, `.`, `:`).
fn gcp_iam_read_url(parsed: &reqwest::Url) -> bool {
    let project = parsed.path().strip_prefix(GCP_IAM_READ_PREFIX).and_then(|rest| rest.strip_suffix(GCP_IAM_READ_SUFFIX));
    parsed.host_str() == Some(GCP_IAM_READ_HOST)
        && parsed.query().is_none()
        && parsed.fragment().is_none()
        && project.is_some_and(|p| {
            !p.is_empty()
                && p.len() <= 100
                && p.starts_with(|c: char| c.is_ascii_lowercase())
                && p.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-.:".contains(c))
        })
}

impl Client {
    /// Google's `projects.getIamPolicy`: a read that the API exposes only as a POST (JSON body). Allowed
    /// for exactly that path on the Resource Manager host; everything else is refused before connecting.
    pub async fn post_gcp_iam_read(&self, url: &str, headers: &[(&str, String)], body: Vec<u8>) -> Result<Answer, CollectError> {
        let parsed = reqwest::Url::parse(url).map_err(|_| CollectError::InvalidInput)?;
        if !gcp_iam_read_url(&parsed) {
            return Err(CollectError::NotAllowedHost);
        }
        let (called, host) = self.target(url)?;
        let mut request = self.inner.post(called).header("content-type", "application/json").body(body);
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        self.send(request, &host).await
    }
}

#[cfg(test)]
mod gcp_iam_read_tests {
    use super::*;

    #[test]
    fn only_the_project_iam_policy_path() {
        let ok = |u: &str| gcp_iam_read_url(&reqwest::Url::parse(u).unwrap());
        assert!(ok("https://cloudresourcemanager.googleapis.com/v1/projects/omnia-test-project:getIamPolicy"));
        assert!(ok("https://cloudresourcemanager.googleapis.com/v1/projects/example.com:legacy-1:getIamPolicy"));
        assert!(!ok("https://cloudresourcemanager.googleapis.com/v1/projects/p:setIamPolicy"));
        assert!(!ok("https://cloudresourcemanager.googleapis.com/v1/projects/p:getIamPolicy/../"));
        assert!(!ok("https://cloudresourcemanager.googleapis.com/v1/projects/p:getIamPolicy?x=1"));
        assert!(!ok("https://cloudresourcemanager.googleapis.com/v1/projects/p%2F:getIamPolicy"));
        assert!(!ok("https://cloudresourcemanager.googleapis.com/v3/projects/p:getIamPolicy"));
        assert!(!ok("https://cloudresourcemanager.googleapis.com/v1/projects/:getIamPolicy"));
        assert!(!ok("https://compute.googleapis.com/v1/projects/p:getIamPolicy"));
    }

    #[tokio::test]
    async fn other_posts_are_refused_before_connecting() {
        let client = Client::new();
        for url in [
            "https://cloudresourcemanager.googleapis.com/v1/projects/p:setIamPolicy",
            "https://cloudresourcemanager.googleapis.com/v1/projects/p:getIamPolicy/../",
            "https://storage.googleapis.com/v1/projects/p:getIamPolicy",
            "https://cloudresourcemanager.googleapis.com.evil.example/v1/projects/p:getIamPolicy",
            "http://cloudresourcemanager.googleapis.com/v1/projects/p:getIamPolicy",
            "https://cloudresourcemanager.googleapis.com:8443/v1/projects/p:getIamPolicy",
        ] {
            assert_eq!(client.post_gcp_iam_read(url, &[], Vec::new()).await.unwrap_err(), CollectError::NotAllowedHost, "{url}");
        }
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_official_hosts() {
        assert!(host_allowed("ec2.eu-central-1.amazonaws.com"));
        assert!(host_allowed("management.azure.com"));
        assert!(host_allowed("compute.googleapis.com"));
        assert!(host_allowed("api.hetzner.cloud"));
        assert!(!host_allowed("amazonaws.com.evil.example"));
        assert!(!host_allowed("evilamazonaws.com"));
        assert!(!host_allowed("192.168.50.1"));
        assert!(!host_allowed("management.azure.com.evil.example"));
    }

    #[tokio::test]
    async fn refuses_before_connecting() {
        let client = Client::new();
        assert_eq!(client.get("https://example.org/", &[]).await.unwrap_err(), CollectError::NotAllowedHost);
        assert_eq!(client.get("http://api.hetzner.cloud/v1/servers", &[]).await.unwrap_err(), CollectError::NotAllowedHost);
        assert_eq!(client.get("https://api.hetzner.cloud:8443/v1/servers", &[]).await.unwrap_err(), CollectError::NotAllowedHost);
        assert_eq!(client.get("https://user@api.hetzner.cloud/v1/servers", &[]).await.unwrap_err(), CollectError::NotAllowedHost);
        assert_eq!(client.post_form("https://api.hetzner.cloud/v1/servers", &[]).await.unwrap_err(), CollectError::NotAllowedHost);
        assert_eq!(client.post_form("https://management.azure.com/oauth2/v2.0/token", &[]).await.unwrap_err(), CollectError::NotAllowedHost);
    }

    #[tokio::test]
    async fn aws_json_posts_only_for_cloudtrail_reads() {
        let client = Client::new();
        let target = |t: &str| vec![("x-amz-target", t.to_string())];
        let read = AWS_JSON_READ_TARGETS[0];
        let url = "https://cloudtrail.eu-west-1.amazonaws.com/";
        // other operations, a missing target, other hosts, plain HTTP, ports, user info: refused before connecting
        for bad in ["com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.StopLogging", "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.DeleteTrail", "", "DescribeTrails"] {
            assert_eq!(client.post_aws_json(url, &target(bad), Vec::new()).await.unwrap_err(), CollectError::NotAllowedHost, "{bad}");
        }
        assert_eq!(client.post_aws_json(url, &[], Vec::new()).await.unwrap_err(), CollectError::NotAllowedHost);
        for bad_url in [
            "https://management.azure.com/",
            "https://api.hetzner.cloud/",
            "https://oauth2.googleapis.com/token",
            "https://amazonaws.com.evil.example/",
            "https://evilamazonaws.com/",
            "http://cloudtrail.eu-west-1.amazonaws.com/",
            "https://cloudtrail.eu-west-1.amazonaws.com:8443/",
            "https://user@cloudtrail.eu-west-1.amazonaws.com/",
            "not a url",
        ] {
            assert_eq!(client.post_aws_json(bad_url, &target(read), Vec::new()).await.unwrap_err(), CollectError::NotAllowedHost, "{bad_url}");
        }
    }
}
