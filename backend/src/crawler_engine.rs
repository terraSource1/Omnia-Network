// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Web appliance fingerprinting and subnet spidering, as `OmniaCrawlerEngine`
//! (src/core/crawler_engine.py). Unlike Python, no probe ever reaches a loopback or
//! link-local address, not after a redirect nor through DNS rebinding: from this process
//! such a request would reach Omnia's own backends as the trusted local console (ADR-005).
//! Probes run with bounded concurrency and timeouts.

use crate::crawler_html;
use crate::network_audit::{forbidden_target, PublicOnly};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

pub const DEFAULT_WEB_PORTS: [i64; 6] = [80, 443, 8080, 8443, 8000, 9100];
pub const USER_AGENT: &str = "OmniaNetwork-Crawler/1.0 (Enterprise Network Auditor; Safe-Mode)";
/// More ports than this per request are refused; Python takes any number.
pub const MAX_PORTS: usize = 64;
/// Hosts probed per spider request at most, whatever `max_hosts` asks (Python has no ceiling).
pub const MAX_SPIDER_HOSTS: usize = 1024;
const PORT_TIMEOUT: Duration = Duration::from_secs(1);
const HTTP_TIMEOUT: Duration = Duration::from_millis(3500);
/// TCP connection attempts in flight per request (Python starts them all at once).
const PROBE_CONCURRENCY: usize = 256;
/// Pages being fingerprinted at once, across requests, as Python's `asyncio.Semaphore(25)`.
static FINGERPRINTS: Semaphore = Semaphore::const_new(25);
/// httpx's default redirect limit.
const MAX_REDIRECTS: usize = 20;
/// Python reads the whole body and keeps 100 000 characters; this many bytes always hold them.
const MAX_BODY_BYTES: usize = 512 * 1024;
const MAX_TEXT_CHARS: usize = 100_000;
const MAX_LINKS: usize = 15;
const REDIRECT_CODES: [u16; 5] = [301, 302, 303, 307, 308];

struct Signature {
    vendor: &'static str,
    category: &'static str,
    patterns: &'static [&'static str],
    icon: &'static str,
}

/// `HARDWARE_WEB_SIGNATURES`; the patterns are plain text, so `re.search` is a substring test.
const SIGNATURES: [Signature; 10] = [
    Signature { vendor: "Zebra Technologies", category: "Industrial Printer", patterns: &["zebra", "link-os", "zpl", "printer status", "zebra technologies", "printserver"], icon: "🖨️" },
    Signature { vendor: "HP Inc. / Enterprise", category: "LaserJet / Network Printer", patterns: &["hewlett-packard", "hp embedded web server", "hp color laserjet", "hp laserjet", "hp web jetadmin"], icon: "🖨️" },
    Signature { vendor: "Brother Industries", category: "Network Printer", patterns: &["brother hl-", "brother mfc-", "brother web based management", "brother industries"], icon: "🖨️" },
    Signature { vendor: "Cisco Systems", category: "Network Switch / Router", patterns: &["cisco ios", "cisco systems", "cisco catalyst", "cisco web management", "cisco integrated management"], icon: "🌐" },
    Signature { vendor: "MikroTik", category: "Router / Switch", patterns: &["mikrotik", "routeros", "webfig"], icon: "📡" },
    Signature { vendor: "Fortinet", category: "Security Appliance / Firewall", patterns: &["fortigate", "fortinet", "fortios"], icon: "🛡️" },
    Signature { vendor: "Synology", category: "Storage NAS", patterns: &["synology", "diskstation manager", "dsm"], icon: "💾" },
    Signature { vendor: "OpenWrt", category: "Access Point / Gateway", patterns: &["openwrt", "luci", "openwrt console"], icon: "📶" },
    Signature { vendor: "VMware / Proxmox", category: "Virtualization Hypervisor", patterns: &["vmware esxi", "proxmox ve", "virtual environment"], icon: "🖥️" },
    Signature { vendor: "Omnia Enterprise", category: "Omnia Network Hub", patterns: &["omnia api", "omnia enterprise", "omnia web server", "omnia-network"], icon: "⚡" },
];

/// What a target name or address resolves to.
pub enum Target {
    Allowed(Vec<IpAddr>),
    /// Only loopback or link-local addresses.
    Forbidden,
    Unresolved,
}

pub async fn resolve_target(host: &str) -> Target {
    let Ok(found) = tokio::net::lookup_host((host, 0)).await else { return Target::Unresolved };
    let mut all: Vec<IpAddr> = Vec::new();
    for addr in found {
        if !all.contains(&addr.ip()) {
            all.push(addr.ip());
        }
    }
    let allowed: Vec<IpAddr> = all.iter().copied().filter(|ip| !forbidden_target(ip)).collect();
    match (all.is_empty(), allowed.is_empty()) {
        (true, _) => Target::Unresolved,
        (false, true) => Target::Forbidden,
        (false, false) => Target::Allowed(allowed),
    }
}

/// The HTTP client and the connection budget of one request.
#[derive(Clone)]
pub struct Prober {
    client: reqwest::Client,
    probes: Arc<Semaphore>,
}

impl Prober {
    pub fn new() -> Result<Self, reqwest::Error> {
        // no proxy: a proxy would resolve names itself, past the loopback check
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(PublicOnly))
            .no_proxy()
            .timeout(HTTP_TIMEOUT)
            .user_agent(USER_AGENT)
            .build()?;
        Ok(Prober { client, probes: Arc::new(Semaphore::new(PROBE_CONCURRENCY)) })
    }

    /// `is_port_open`: a TCP connection within a second, to any of the addresses.
    async fn port_open(&self, addrs: &[IpAddr], port: i64) -> bool {
        let Ok(port) = u16::try_from(port) else { return false };
        if port == 0 {
            return false;
        }
        let Ok(_permit) = self.probes.acquire().await else { return false };
        let attempt = async {
            for ip in addrs {
                if tokio::net::TcpStream::connect((*ip, port)).await.is_ok() {
                    return true;
                }
            }
            false
        };
        tokio::time::timeout(PORT_TIMEOUT, attempt).await.unwrap_or(false)
    }

    /// `scan_host_all_web_ports`: the open ports first, then a fingerprint of each, in port order.
    pub async fn scan_host(&self, host: &str, addrs: &[IpAddr], ports: &[i64]) -> Vec<Value> {
        let mut checks = JoinSet::new();
        for (index, port) in ports.iter().copied().enumerate() {
            let (prober, addrs) = (self.clone(), addrs.to_vec());
            checks.spawn(async move { (index, prober.port_open(&addrs, port).await) });
        }
        let mut open = vec![false; ports.len()];
        while let Some(Ok((index, is_open))) = checks.join_next().await {
            open[index] = is_open;
        }
        let mut probes = JoinSet::new();
        for (index, port) in ports.iter().copied().enumerate().filter(|(i, _)| open[*i]) {
            let (prober, host, addrs) = (self.clone(), host.to_string(), addrs.to_vec());
            let protocol = if port == 443 || port == 8443 { "https" } else { "http" };
            probes.spawn(async move { (index, prober.fingerprint(&host, &addrs, port, protocol).await) });
        }
        let mut found: Vec<(usize, Value)> = Vec::new();
        while let Some(Ok((index, result))) = probes.join_next().await {
            if let Some(result) = result {
                found.push((index, result));
            }
        }
        found.sort_by_key(|(index, _)| *index);
        found.into_iter().map(|(_, v)| v).collect()
    }

    /// `spider_subnet`'s probing: every host at once (within the budget), results in host order.
    pub async fn spider(&self, hosts: &[IpAddr], ports: &[i64]) -> Vec<Value> {
        let mut scans = JoinSet::new();
        for (index, ip) in hosts.iter().copied().enumerate() {
            let (prober, ports) = (self.clone(), ports.to_vec());
            scans.spawn(async move { (index, prober.scan_host(&ip.to_string(), &[ip], &ports).await) });
        }
        let mut per_host: Vec<Vec<Value>> = vec![Vec::new(); hosts.len()];
        while let Some(Ok((index, results))) = scans.join_next().await {
            per_host[index] = results;
        }
        per_host.into_iter().flatten().collect()
    }

    /// A GET that follows redirects like httpx, checking every hop; the response and the
    /// address httpx would show for it.
    async fn get(&self, written: &str) -> Result<(reqwest::Response, String), String> {
        let mut url = reqwest::Url::parse(written).map_err(|e| e.to_string())?;
        let mut shown = crawler_html::httpx_display(&url, written);
        for _ in 0..=MAX_REDIRECTS {
            let literal = match url.host() {
                Some(url::Host::Ipv4(v4)) => Some(IpAddr::V4(v4)),
                Some(url::Host::Ipv6(v6)) => Some(IpAddr::V6(v6)),
                _ => None,
            };
            if literal.is_some_and(|ip| forbidden_target(&ip)) {
                return Err("target address not allowed (loopback/link-local)".into());
            }
            let response = self.client.get(url.clone()).send().await.map_err(|e| e.to_string())?;
            if !REDIRECT_CODES.contains(&response.status().as_u16()) {
                return Ok((response, shown));
            }
            let Some(location) = response.headers().get(reqwest::header::LOCATION).and_then(|l| l.to_str().ok()).map(str::to_string) else {
                return Ok((response, shown));
            };
            url = url.join(&location).map_err(|e| e.to_string())?;
            shown = crawler_html::httpx_display(&url, &location);
        }
        Err(format!("Exceeded maximum allowed redirects ({MAX_REDIRECTS})"))
    }

    /// `fingerprint_endpoint`; `None` where Python's probe fails.
    async fn fingerprint(&self, host: &str, addrs: &[IpAddr], port: i64, protocol: &str) -> Option<Value> {
        let _permit = FINGERPRINTS.acquire().await.ok()?;
        let mut ssl_info = Value::Null;
        if protocol == "https" {
            let (host, addrs) = (host.to_string(), addrs.to_vec());
            ssl_info = tokio::task::spawn_blocking(move || inspect_tls(&host, &addrs, port as u16)).await.ok().flatten().unwrap_or(Value::Null);
        }
        let shown_host = match host.parse::<IpAddr>() {
            Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
            _ => host.to_string(),
        };
        let (mut response, url) = self.get(&format!("{protocol}://{shown_host}:{port}")).await.ok()?;
        let status = response.status().as_u16();
        let headers = header_map(response.headers());
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            body.extend_from_slice(&chunk);
            if body.len() >= MAX_BODY_BYTES {
                break;
            }
        }
        let content_type = headers.get("content-type").cloned().unwrap_or_default();
        let html_text: String = decode(&body, &content_type).chars().take(MAX_TEXT_CHARS).collect();

        let title = crawler_html::title(&html_text);
        let own_netloc = crawler_html::netloc(&url).ok()?;
        let mut links: Vec<String> = Vec::new();
        for href in crawler_html::hrefs(&html_text) {
            let href = href.trim();
            if !href.is_empty() && !href.starts_with('#') && !href.starts_with("javascript:") && !href.starts_with("mailto:") {
                let full = crawler_html::urljoin(&url, href).ok()?;
                if crawler_html::netloc(&full).ok()? == own_netloc && !links.contains(&full) {
                    links.push(full);
                }
            }
            if links.len() >= MAX_LINKS {
                break;
            }
        }

        let header = |name: &str| headers.get(name).cloned().unwrap_or_default();
        let searchable = format!("{title} {} {} {html_text}", header("server"), header("x-powered-by")).to_lowercase();
        let technologies: Vec<Value> = SIGNATURES
            .iter()
            .filter(|s| s.patterns.iter().any(|p| searchable.contains(p)))
            .map(|s| json!({ "vendor": s.vendor, "category": s.category, "icon": s.icon }))
            .collect();
        let server = Some(header("server")).filter(|s| !s.is_empty()).unwrap_or_else(|| "Generic HTTP".into());
        let powered = header("x-powered-by");
        let banner = if powered.is_empty() { server.clone() } else { format!("{server} ({powered})") };
        let or_not_set = |name: &str| headers.get(name).cloned().unwrap_or_else(|| "NOT SET".into());
        Some(json!({
            "url": url,
            "target_host": host,
            "port": port,
            "protocol": protocol,
            "status_code": status,
            "title": if title.is_empty() { "(Nessun Titolo Web)".to_string() } else { title },
            "server_banner": banner,
            "technologies": technologies,
            "ssl_info": ssl_info,
            "discovered_links_count": links.len(),
            "sample_links": links.iter().take(5).collect::<Vec<_>>(),
            "headers_summary": {
                "content_type": content_type,
                "server": server,
                "x_frame_options": or_not_set("x-frame-options"),
                "strict_transport_security": or_not_set("strict-transport-security"),
            },
        }))
    }
}

/// `dict(response.headers)`: lowercase names, repeated headers joined with ", ".
fn header_map(headers: &reqwest::header::HeaderMap) -> HashMap<String, String> {
    let text = |v: &reqwest::header::HeaderValue| {
        String::from_utf8(v.as_bytes().to_vec()).unwrap_or_else(|_| v.as_bytes().iter().map(|b| char::from(*b)).collect())
    };
    headers
        .keys()
        .map(|name| (name.as_str().to_string(), headers.get_all(name).iter().map(text).collect::<Vec<_>>().join(", ")))
        .collect()
}

/// `response.text`: the charset of the Content-Type, else UTF-8, with replacement characters.
fn decode(body: &[u8], content_type: &str) -> String {
    let charset = content_type
        .split(';')
        .skip(1)
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("charset"))
        .map(|(_, v)| v.trim().trim_matches(['"', '\'']).to_ascii_lowercase());
    if let Some(label) = charset.as_deref() {
        // Python's latin-1 is ISO-8859-1 proper, not the WHATWG alias for windows-1252
        if ["latin-1", "latin1", "iso-8859-1", "iso8859-1", "l1", "iso_8859_1"].contains(&label) {
            return body.iter().map(|b| char::from(*b)).collect();
        }
        if let Some(encoding) = encoding_rs::Encoding::for_label(label.as_bytes()) {
            return encoding.decode_without_bom_handling(body).0.into_owned();
        }
    }
    String::from_utf8_lossy(body).into_owned()
}

/// rustls' names of the suites it negotiates, as OpenSSL (and so Python) reports them.
fn openssl_cipher_name(suite: rustls::CipherSuite) -> String {
    let name = format!("{suite:?}");
    let mapped = match name.as_str() {
        "TLS13_AES_256_GCM_SHA384" => "TLS_AES_256_GCM_SHA384",
        "TLS13_AES_128_GCM_SHA256" => "TLS_AES_128_GCM_SHA256",
        "TLS13_CHACHA20_POLY1305_SHA256" => "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => "ECDHE-ECDSA-AES256-GCM-SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => "ECDHE-ECDSA-AES128-GCM-SHA256",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => "ECDHE-ECDSA-CHACHA20-POLY1305",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => "ECDHE-RSA-AES256-GCM-SHA384",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => "ECDHE-RSA-AES128-GCM-SHA256",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => "ECDHE-RSA-CHACHA20-POLY1305",
        _ => return name,
    };
    mapped.to_string()
}

/// Reads certificates without trusting them, as Python's `CERT_NONE` context.
#[derive(Debug)]
struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// `inspect_tls_certificate`. Python's unverified context returns an empty certificate
/// dict, so its report never carries certificate details: the same fields are reported here.
fn inspect_tls(host: &str, addrs: &[IpAddr], port: u16) -> Option<Value> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    let name = match host.parse::<IpAddr>() {
        Ok(ip) => rustls::pki_types::ServerName::from(ip),
        Err(_) => rustls::pki_types::ServerName::try_from(host.to_string()).ok()?,
    };
    let mut socket = addrs.iter().find_map(|ip| std::net::TcpStream::connect_timeout(&SocketAddr::new(*ip, port), HTTP_TIMEOUT).ok())?;
    socket.set_read_timeout(Some(HTTP_TIMEOUT)).ok()?;
    socket.set_write_timeout(Some(HTTP_TIMEOUT)).ok()?;
    let mut tls = rustls::ClientConnection::new(Arc::new(config), name).ok()?;
    for _ in 0..32 {
        if !tls.is_handshaking() {
            break;
        }
        if tls.complete_io(&mut socket).ok()? == (0, 0) {
            return None;
        }
    }
    if tls.is_handshaking() || tls.peer_certificates().is_none_or(|c| c.is_empty()) {
        return None;
    }
    let version = match tls.protocol_version()? {
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3".to_string(),
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2".to_string(),
        other => format!("{other:?}"),
    };
    let cipher = tls.negotiated_cipher_suite().map_or_else(|| "Unknown".to_string(), |s| openssl_cipher_name(s.suite()));
    Some(json!({
        "common_name": host,
        "issuer_cn": "Unknown",
        "not_after": null,
        "days_left": null,
        "is_expired": false,
        "is_self_signed": false,
        "tls_version": version,
        "cipher": cipher,
    }))
}

/// `int(text)` of a prefix written with ASCII digits only.
fn prefix_digits(text: &str, max: u32) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let trimmed = text.trim_start_matches('0');
    if trimmed.len() > 3 {
        return None;
    }
    let n = if trimmed.is_empty() { 0 } else { trimmed.parse().ok()? };
    (n <= max).then_some(n)
}

/// `_prefix_from_ip_int`: the prefix of a contiguous mask.
fn mask_prefix(bits: u32) -> Option<u32> {
    let zeros = bits.trailing_zeros();
    let prefix = 32 - zeros;
    let ones = if zeros == 32 { 0 } else { bits >> zeros };
    let all_ones = if prefix == 0 { 0 } else { u32::MAX >> (32 - prefix) };
    (ones == all_ones).then_some(prefix)
}

/// A network as `ipaddress.ip_network(text, strict=False)` reads it: the address with
/// its host bits cleared, and the prefix length.
pub fn parse_network(text: &str) -> Option<(IpAddr, u32)> {
    let mut parts = text.split('/');
    let (address, prefix) = (parts.next()?, parts.next());
    if parts.next().is_some() {
        return None;
    }
    if let Ok(v4) = address.parse::<Ipv4Addr>() {
        let prefix = match prefix {
            None => 32,
            Some(p) => match prefix_digits(p, 32) {
                Some(n) => n,
                None => {
                    let mask = u32::from(p.parse::<Ipv4Addr>().ok()?);
                    mask_prefix(mask).or_else(|| mask_prefix(!mask))?
                }
            },
        };
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        return Some((IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask)), prefix));
    }
    let v6 = address.parse::<Ipv6Addr>().ok()?;
    let prefix = match prefix {
        None => 128,
        Some(p) => prefix_digits(p, 128)?,
    };
    let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
    Some((IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask)), prefix))
}

/// `[str(ip) for ip in net.hosts()][:max_hosts]`, never more than `MAX_SPIDER_HOSTS`
/// (and without listing a large network first, as Python does).
pub fn hosts(network: IpAddr, prefix: u32, max_hosts: i64) -> Vec<IpAddr> {
    let (bits, base) = match network {
        IpAddr::V4(v4) => (32, u128::from(u32::from(v4))),
        IpAddr::V6(v6) => (128, u128::from(v6)),
    };
    let size_bits = bits - prefix;
    let (first, count) = match size_bits {
        0 => (base, 1u128),
        1 => (base, 2),
        // IPv4 leaves out the network and broadcast addresses, IPv6 only the first one
        n => (base + 1, (if n == 128 { u128::MAX } else { (1u128 << n) - 1 }) - u128::from(bits == 32)),
    };
    let wanted = if max_hosts >= 0 { (max_hosts as u128).min(count) } else { count.saturating_sub(max_hosts.unsigned_abs() as u128) };
    let take = wanted.min(MAX_SPIDER_HOSTS as u128) as usize;
    (0..take)
        .map(|i| {
            let value = first + i as u128;
            match network {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::from(value as u32)),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::from(value)),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Expected values from Python 3.12's ipaddress
    #[test]
    fn networks_like_python() {
        let net = |s: &str| parse_network(s).map(|(ip, p)| format!("{ip}/{p}"));
        assert_eq!(net("10.0.0.7/24").as_deref(), Some("10.0.0.0/24"));
        assert_eq!(net("10.0.0.0/255.255.255.0").as_deref(), Some("10.0.0.0/24"));
        assert_eq!(net("10.0.0.1/0.0.0.3").as_deref(), Some("10.0.0.0/30"));
        assert_eq!(net("10.0.0.0/024").as_deref(), Some("10.0.0.0/24"));
        assert_eq!(net("192.0.2.9").as_deref(), Some("192.0.2.9/32"));
        assert_eq!(net("2001:db8::5/64").as_deref(), Some("2001:db8::/64"));
        for bad in ["abc", "10.0.0.0/33", "300.1.1.1", "01.2.3.4", "10.0.0.0/ 24", "10.0.0.0/", "10.0.0.0/+8", "1/2/3", "::/129"] {
            assert_eq!(net(bad), None, "{bad}");
        }
    }

    #[test]
    fn hosts_like_python() {
        let list = |s: &str, n: i64| {
            let (ip, p) = parse_network(s).unwrap();
            hosts(ip, p, n).iter().map(ToString::to_string).collect::<Vec<_>>()
        };
        assert_eq!(list("192.0.2.0/30", 254), ["192.0.2.1", "192.0.2.2"]);
        assert_eq!(list("192.0.2.0/31", 254), ["192.0.2.0", "192.0.2.1"]);
        assert_eq!(list("192.0.2.5/32", 254), ["192.0.2.5"]);
        assert_eq!(list("192.0.2.0/29", -2), ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]);
        assert_eq!(list("192.0.2.0/29", -20), Vec::<String>::new());
        assert_eq!(list("2001:db8::/126", 254), ["2001:db8::1", "2001:db8::2", "2001:db8::3"]);
        assert_eq!(list("10.0.0.0/8", 100_000).len(), MAX_SPIDER_HOSTS);
        assert_eq!(list("2001:db8::/32", -1).len(), MAX_SPIDER_HOSTS);
    }

    #[tokio::test]
    async fn loopback_targets_are_refused() {
        for target in ["127.0.0.1", "localhost", "::1", "169.254.169.254"] {
            assert!(matches!(resolve_target(target).await, Target::Forbidden), "{target}");
        }
        assert!(matches!(resolve_target("nonexistent.invalid").await, Target::Unresolved));
        assert!(matches!(resolve_target("192.0.2.1").await, Target::Allowed(_)));
    }

    #[tokio::test]
    async fn redirects_to_loopback_are_not_followed() {
        let prober = Prober::new().unwrap();
        for url in ["http://127.0.0.1:8000/api/users", "http://[::1]:8000/", "http://localhost:8000/", "http://2130706433:8000/"] {
            let error = prober.get(url).await.unwrap_err();
            assert!(error.contains("not allowed") || error.contains("error"), "{url}: {error}");
        }
    }

    /// Against `openssl s_server`; the expected reports are what Python's
    /// `inspect_tls_certificate` returns for the same servers.
    #[test]
    fn tls_reports_like_python() {
        let dir = std::env::temp_dir().join(format!("omnia-crawler-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (key, cert) = (dir.join("key.pem"), dir.join("cert.pem"));
        let made = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=t", "-keyout"])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .output();
        if !made.is_ok_and(|o| o.status.success()) {
            eprintln!("openssl not available: skipped");
            return;
        }
        for (flag, version, cipher) in [("-tls1_3", "TLSv1.3", "TLS_AES_256_GCM_SHA384"), ("-tls1_2", "TLSv1.2", "ECDHE-ECDSA-AES256-GCM-SHA384")] {
            let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let mut server = std::process::Command::new("openssl")
                .args(["s_server", "-quiet", "-naccept", "1", flag, "-accept", &format!("127.0.0.1:{port}"), "-cert"])
                .arg(&cert)
                .arg("-key")
                .arg(&key)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let localhost = [IpAddr::from([127, 0, 0, 1])];
            let mut report = None;
            for _ in 0..50 {
                report = inspect_tls("127.0.0.1", &localhost, port);
                if report.is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = server.kill();
            let _ = server.wait();
            assert_eq!(
                report.unwrap(),
                json!({ "common_name": "127.0.0.1", "issuer_cn": "Unknown", "not_after": null, "days_left": null,
                        "is_expired": false, "is_self_signed": false, "tls_version": version, "cipher": cipher })
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn body_text_like_httpx() {
        assert_eq!(decode(b"caf\xe9", "text/html; charset=ISO-8859-1"), "café");
        assert_eq!(decode("café".as_bytes(), "text/html"), "café");
        assert_eq!(decode(b"\xef\xbb\xbfx", "text/html; charset=utf-8"), "\u{feff}x");
    }
}
