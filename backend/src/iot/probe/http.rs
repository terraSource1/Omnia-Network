// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! HTTP and TLS: `GET /` on the web ports that answered the port check, reading the `Server` header
//! and the `<title>` of the first 16 KB, and for TLS the certificate subject CN/O and issuer O, read
//! without trusting the certificate. No redirects, no proxy, no cookies, no idle connections kept.

use super::{Observation, Scope};
use crate::iot::evidence;
use std::net::IpAddr;
use std::time::Duration;

/// Longest part of an answer read (`<title>` is looked for in it).
pub const HEAD_MAX_BYTES: usize = 16 * 1024;
pub const CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const USER_AGENT: &str = "Omnia-IoT-Probe/1.0";
const TITLE_CHARS: usize = 200;
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0A];

/// The client of one probe run: no redirects, no proxy, any certificate accepted (only read), the
/// leaf certificate kept for `certificate_names`, no idle connections.
pub fn client() -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .pool_max_idle_per_host(0)
        .danger_accept_invalid_certs(true)
        .tls_info(true)
        .user_agent(USER_AGENT)
        .build()
        .map_err(|e| tracing::warn!("IoT probe HTTP client unavailable: {e}"))
        .ok()
}

/// What one web port said.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Page {
    pub server: String,
    pub title: String,
    /// The leaf certificate (DER) of a TLS port.
    pub certificate: Option<Vec<u8>>,
}

/// The body of `response`, at most `max` bytes (the rest is never read).
pub async fn read_capped(mut response: reqwest::Response, max: usize) -> Vec<u8> {
    let mut body = Vec::new();
    while body.len() < max {
        match response.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk[..chunk.len().min(max - body.len())]),
            _ => break,
        }
    }
    body
}

/// `GET /` on `ip:port` (HTTPS when `tls`). None outside `scope`, on errors and on timeouts. Any
/// status is read (a 401 or a redirect still names the server); a redirect is never followed.
pub async fn get_root(client: &reqwest::Client, ip: IpAddr, port: u16, tls: bool, scope: Scope) -> Option<Page> {
    if !scope.allows(ip) {
        return None;
    }
    let host = match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    let url = reqwest::Url::parse(&format!("{}://{host}:{port}/", if tls { "https" } else { "http" })).ok()?;
    let request = async {
        let response = client.get(url).send().await.ok()?;
        let server = response.headers().get(reqwest::header::SERVER).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).unwrap_or_default();
        let certificate = response.extensions().get::<reqwest::tls::TlsInfo>().and_then(|info| info.peer_certificate()).map(<[u8]>::to_vec);
        let head = read_capped(response, HEAD_MAX_BYTES).await;
        Some(Page { server, title: title_of(&head).unwrap_or_default(), certificate })
    };
    tokio::time::timeout(REQUEST_TIMEOUT, request).await.ok().flatten()
}

/// The text of the first `<title>` in `head` (entities decoded, tags dropped, capped).
pub fn title_of(head: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(&head[..head.len().min(HEAD_MAX_BYTES)]);
    let lower = text.to_ascii_lowercase();
    let open = lower.find("<title")?;
    let start = open + lower[open..].find('>')? + 1;
    let end = lower[start..].find("</title").map_or(lower.len(), |e| start + e);
    let title = crate::threat_news::parse::plain_text(&text[start..end], TITLE_CHARS);
    (!title.is_empty()).then_some(title)
}

/// Subject CN/O and issuer O of a certificate (raw, cleaned when stored).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CertNames {
    pub subject_cn: String,
    pub subject_o: String,
    pub issuer_o: String,
}

/// Reads the names of an X.509 certificate (DER) without checking it.
pub fn certificate_names(der: &[u8]) -> Option<CertNames> {
    use crate::service_checks::der_element;
    let (tag, cert_start, _) = der_element(der, 0)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs_start, tbs_end) = der_element(der, cert_start)?;
    if tag != 0x30 {
        return None;
    }
    let mut pos = tbs_start;
    if der_element(der, pos)?.0 == 0xa0 {
        pos = der_element(der, pos)?.2;
    }
    // serialNumber, signature, issuer, validity, subject
    let mut parts = Vec::with_capacity(5);
    for expected in [0x02, 0x30, 0x30, 0x30, 0x30] {
        let (tag, start, end) = der_element(der, pos)?;
        if tag != expected || end > tbs_end {
            return None;
        }
        parts.push((start, end));
        pos = end;
    }
    let (issuer, subject) = (parts[2], parts[4]);
    Some(CertNames {
        subject_cn: name_attribute(der, subject, OID_COMMON_NAME).unwrap_or_default(),
        subject_o: name_attribute(der, subject, OID_ORGANIZATION).unwrap_or_default(),
        issuer_o: name_attribute(der, issuer, OID_ORGANIZATION).unwrap_or_default(),
    })
}

/// The first value of attribute `oid` in a Name (SEQUENCE of SET of SEQUENCE {OID, value}).
fn name_attribute(der: &[u8], (start, end): (usize, usize), oid: &[u8]) -> Option<String> {
    use crate::service_checks::der_element;
    let mut pos = start;
    while pos < end {
        let (_, set_start, set_end) = der_element(der, pos)?;
        let mut inner = set_start;
        while inner < set_end {
            let (_, seq_start, seq_end) = der_element(der, inner)?;
            let (tag, oid_start, oid_end) = der_element(der, seq_start)?;
            if tag == 0x06 && &der[oid_start..oid_end] == oid {
                let (kind, value_start, value_end) = der_element(der, oid_end)?;
                return Some(der_string(kind, &der[value_start..value_end]));
            }
            inner = seq_end;
        }
        pos = set_end;
    }
    None
}

/// A DER string: BMPString as UTF-16BE, everything else as (lossy) UTF-8 / Latin text.
fn der_string(kind: u8, bytes: &[u8]) -> String {
    if kind == 0x1e {
        let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// The observations of a host's web ports: the first meaningful `Server` and title, and the names of
/// the first readable certificate.
pub fn observations(pages: &[Page]) -> Vec<Observation> {
    let mut out = Vec::new();
    // a port answering `Server: null` must not hide the real value of the next one
    let first = |pick: fn(&Page) -> &str| pages.iter().map(pick).find(|v| super::has_value(v)).map(str::to_string);
    if let Some(server) = first(|p| &p.server) {
        out.push(Observation::new(evidence::HTTP, "server".into(), &server));
    }
    if let Some(title) = first(|p| &p.title) {
        out.push(Observation::new(evidence::HTTP, "title".into(), &title));
    }
    if let Some(names) = pages.iter().filter_map(|p| p.certificate.as_deref()).find_map(certificate_names) {
        for (key, value) in [("subject_cn", names.subject_cn), ("subject_o", names.subject_o), ("issuer_o", names.issuer_o)] {
            if super::has_value(&value) {
                out.push(Observation::new(evidence::TLS, key.into(), &value));
            }
        }
    }
    out
}
