// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! URL and LAN host audits, as `run_url_security_audit` and `run_local_security_audit`
//! (src/routers/directory_scanner.py). Unlike Python, the URL audit never connects to a
//! loopback or link-local address, not even after a redirect: from this process such a
//! request would reach Omnia's own backends as the trusted local console (ADR-005).

use crate::malware_engine::Engine;
use crate::malware_signatures;
use crate::server_msg::{Logs, Msg};
use regex::Regex;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

const HTTP_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_REDIRECTS: usize = 30;
const MAX_SAMPLE_BYTES: usize = 4 * 1024 * 1024;
/// Where older versions stored downloaded payloads, under the scan sandbox.
const LEGACY_SAMPLES_DIR: &str = "url_samples";
const USER_AGENT: &str = "OmniaSecurityScanner/2.0 (Payload & Malware Audit)";
const DOWNLOADABLE_EXTENSIONS: [&str; 10] = [".exe", ".bin", ".sh", ".py", ".zip", ".elf", ".dll", ".bat", ".ps1", ".msi"];
const DOWNLOADABLE_TYPES: [&str; 4] = ["application/octet-stream", "application/x-dosexec", "application/zip", "application/x-sh"];
const PROBE_TIMEOUT: Duration = Duration::from_millis(600);
const PORT_TIMEOUT: Duration = Duration::from_millis(350);
const TLS_TIMEOUT: Duration = Duration::from_millis(1500);

/// Python's `ipaddress.ip_address(x).is_private` (3.12).
pub fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let within = |net: [u8; 4], bits: u32| u32::from(*v4) >> (32 - bits) == u32::from(Ipv4Addr::from(net)) >> (32 - bits);
            o[0] == 0 || o[0] == 10 || o[0] == 127 || within([169, 254, 0, 0], 16) || within([172, 16, 0, 0], 12)
                || within([192, 0, 0, 0], 29) || within([192, 0, 0, 170], 31) || within([192, 0, 2, 0], 24)
                || within([192, 168, 0, 0], 16) || within([198, 18, 0, 0], 15) || within([198, 51, 100, 0], 24)
                || within([203, 0, 113, 0], 24) || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback() || v6.is_unspecified() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8) || (s[0] == 0x2001 && s[1] < 0x0200)
                || v6.to_ipv4_mapped().is_some_and(|v4| is_private(&IpAddr::V4(v4)))
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 1)
        }
    }
}

/// Addresses the URL audit must not reach from this process.
pub(crate) fn forbidden_target(ip: &IpAddr) -> bool {
    match ip {
        // 0.0.0.0/8: Linux delivers 0.0.0.0 to this machine
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local() || v4.octets()[0] == 0,
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let nat64 = (s[0], s[1], s[2], s[3], s[4], s[5]) == (0x64, 0xff9b, 0, 0, 0, 0);
            let embedded = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
            v6.is_loopback() || v6.is_unspecified() || (s[0] & 0xffc0) == 0xfe80
                // IPv4-mapped and IPv4-compatible forms, and the NAT64 prefix
                || v6.to_ipv4().is_some_and(|v4| forbidden_target(&IpAddr::V4(v4)))
                || (nat64 && forbidden_target(&IpAddr::V4(embedded)))
        }
    }
}

fn resolve(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    (host, port).to_socket_addrs().map(Iterator::collect)
}

/// The first IPv4 address of `host`, as an AF_INET socket's `connect_ex((host, port))` or
/// `gethostbyname` look it up; the error reads like Python's `gaierror`.
pub fn resolve_ipv4(host: &str) -> Result<Ipv4Addr, String> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    resolve_ipv4_system(host)
}

#[cfg(unix)]
fn resolve_ipv4_system(host: &str) -> Result<Ipv4Addr, String> {
    let name = std::ffi::CString::new(host).map_err(|_| "embedded null character".to_string())?;
    // SAFETY: zeroed hints are valid; getaddrinfo fills `found`, released by freeaddrinfo.
    unsafe {
        let mut hints: libc::addrinfo = std::mem::zeroed();
        hints.ai_family = libc::AF_INET;
        hints.ai_socktype = libc::SOCK_STREAM;
        let mut found: *mut libc::addrinfo = std::ptr::null_mut();
        let rc = libc::getaddrinfo(name.as_ptr(), std::ptr::null(), &hints, &mut found);
        if rc != 0 {
            let text = std::ffi::CStr::from_ptr(libc::gai_strerror(rc)).to_string_lossy().into_owned();
            return Err(format!("[Errno {rc}] {text}"));
        }
        let mut ip = None;
        if !found.is_null() && !(*found).ai_addr.is_null() {
            let sin = &*((*found).ai_addr as *const libc::sockaddr_in);
            ip = Some(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
        }
        libc::freeaddrinfo(found);
        ip.ok_or_else(|| "[Errno -5] No address associated with hostname".to_string())
    }
}

/// Other systems: the standard resolver; the error text is the system's own.
#[cfg(not(unix))]
fn resolve_ipv4_system(host: &str) -> Result<Ipv4Addr, String> {
    if host.contains('\0') {
        return Err("embedded null character".to_string());
    }
    let found = (host, 0).to_socket_addrs().map_err(|e| e.to_string())?;
    found
        .filter_map(|a| match a.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .next()
        .ok_or_else(|| "[Errno -5] No address associated with hostname".to_string())
}

/// getaddrinfo's messages and the EAI_* numbers Python shows with them.
const RESOLVER_ERRORS: [(&str, i32); 5] = [
    ("Name or service not known", -2),
    // macOS spelling of the same failure (EAI_NONAME is 8 there)
    ("nodename nor servname provided, or not known", 8),
    ("Temporary failure in name resolution", -3),
    ("No address associated with hostname", -5),
    ("Servname not supported for ai_socktype", -8),
];

/// Python's text of a resolver or socket error ("[Errno -2] Name or service not known").
pub fn error_text(e: &std::io::Error) -> String {
    let message = e.to_string();
    if let Some(reason) = message.strip_prefix("failed to lookup address information: ") {
        if let Some((text, code)) = RESOLVER_ERRORS.iter().find(|(text, _)| reason == *text) {
            return format!("[Errno {code}] {text}");
        }
    }
    crate::server_monitor_routes::os_error_text(e)
}

struct Labels {
    de: bool,
}

impl Labels {
    fn pick<'a>(&self, de: &'a str, it: &'a str) -> &'a str {
        if self.de { de } else { it }
    }
}

static SUSPICIOUS_URL: LazyLock<[Regex; 3]> = LazyLock::new(|| {
    [
        Regex::new(r"(?i)\.(exe|scr|bat|vbs|ps1|apk|iso|hta|msi)$").unwrap(),
        Regex::new(r"(?i)(paypal|login|verify|secure|update|account|wallet|banking).*\.(tk|ml|ga|cf|gq|xyz|top|work|ru)\b").unwrap(),
        Regex::new(r"@.+@").unwrap(),
    ]
});

pub(crate) const NOT_ALLOWED: &str = "target address not allowed (loopback/link-local)";

/// reqwest's resolver for the URL audit: names are resolved once, here, and loopback or
/// link-local answers are dropped, so a DNS server cannot pass the check with a public
/// address and then hand the connection a loopback one (DNS rebinding).
pub(crate) struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let found = tokio::task::spawn_blocking(move || resolve(&host, 0)).await??;
            let allowed: Vec<SocketAddr> = found.into_iter().filter(|a| !forbidden_target(&a.ip())).collect();
            if allowed.is_empty() {
                return Err(NOT_ALLOWED.into());
            }
            Ok(Box::new(allowed.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// The error with its causes, which carry the resolver's refusal.
pub(crate) fn error_chain(e: &reqwest::Error) -> String {
    let mut text = e.to_string();
    let mut source = std::error::Error::source(e);
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// One request without automatic redirects, so every hop is checked. Literal addresses do
/// not go through the resolver and are checked here.
async fn fetch(client: &reqwest::Client, start: &str) -> Result<reqwest::Response, String> {
    let mut url = reqwest::Url::parse(start).map_err(|e| e.to_string())?;
    for _ in 0..=MAX_REDIRECTS {
        let literal = match url.host() {
            Some(url::Host::Ipv4(v4)) => Some(IpAddr::V4(v4)),
            Some(url::Host::Ipv6(v6)) => Some(IpAddr::V6(v6)),
            _ => None,
        };
        if literal.is_some_and(|ip| forbidden_target(&ip)) {
            return Err(format!("{NOT_ALLOWED}: {}", url.host_str().unwrap_or_default()));
        }
        let response = client.get(url.clone()).send().await.map_err(|e| error_chain(&e))?;
        if !response.status().is_redirection() {
            return Ok(response);
        }
        let Some(next) = response.headers().get(reqwest::header::LOCATION).and_then(|l| l.to_str().ok()).and_then(|l| url.join(l).ok()) else {
            return Ok(response);
        };
        url = next;
    }
    Err(format!("Exceeded {MAX_REDIRECTS} redirects."))
}

fn header(response: &reqwest::Response, name: &str) -> Option<String> {
    response.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
}

/// `run_url_security_audit`. A downloadable payload (`download_sample`) is read up to 4 MB and
/// matched in memory only (signatures and `engine`): never written to disk, never executed.
pub async fn url_audit(raw_url: &str, is_de: bool, download_sample: bool, engine: Arc<Engine>) -> Value {
    let l = Labels { de: is_de };
    let mut logs = Logs::new();
    let mut threats: Vec<Value> = Vec::new();
    let mut url = raw_url.trim().to_string();
    if url.is_empty() {
        logs.push(format!("[ERRORE] {}", l.pick("Keine URL angegeben", "Nessun URL specificato")), Msg::new("url_audit.no_url"));
        return json!({
            "status": "error",
            "message": l.pick("Ungültige URL", "URL non valido"),
            "msg": Msg::new("url_audit.invalid_url"),
            "logs": logs.lines(),
            "logs_msg": logs.msgs(),
            "threats": [],
        });
    }
    if !url.starts_with("http://") && !url.starts_with("https://") {
        url = format!("https://{url}");
    }
    let parsed = reqwest::Url::parse(&url).ok();
    let hostname = parsed.as_ref().and_then(|u| u.host_str()).unwrap_or_default().trim_start_matches('[').trim_end_matches(']').to_lowercase();
    logs.push(format!("[OMNIA URL-SCAN] {} {url}", l.pick("Starte URL-Audit für:", "Inizio audit di sicurezza per:")), Msg::new("url_audit.start").with("url", url.as_str()));
    logs.push(format!("[*] {} {hostname}", l.pick("Ziel-Host:", "Host di destinazione:")), Msg::new("url_audit.target_host").with("host", hostname.as_str()));

    let (mut resolved_ip, mut private) = (String::new(), false);
    let lookup = { let h = hostname.clone(); tokio::task::spawn_blocking(move || resolve(&h, 0)).await };
    match lookup {
        Ok(Ok(addrs)) if !addrs.is_empty() => {
            resolved_ip = addrs[0].ip().to_string();
            private = is_private(&addrs[0].ip());
            let msg = if private { Msg::new("url_audit.dns_private") } else { Msg::new("url_audit.dns_public") };
            logs.push(
                format!("[DNS] {hostname} -> {resolved_ip} {}", if private { "[PRIVATES LAN (RFC 1918)]" } else { "[ÖFFENTLICH / INTERNET]" }),
                msg.with("host", hostname.as_str()).with("ip", resolved_ip.as_str()),
            );
        }
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            let error = error_text(&e);
            logs.push(format!("[DNS WARNUNG] {} {error}", l.pick("DNS-Auflösung fehlgeschlagen:", "Risoluzione DNS fallita:")), Msg::new("url_audit.dns_failed").with("error", error));
        }
        Err(e) => logs.push(
            format!("[DNS WARNUNG] {} {e}", l.pick("DNS-Auflösung fehlgeschlagen:", "Risoluzione DNS fallita:")),
            Msg::new("url_audit.dns_failed").with("error", e.to_string()),
        ),
    }

    let descriptions = [
        ("HIGH_RISK_EXECUTABLE_DOWNLOAD", l.pick("Direkter Download ausführbarer Dateien erkannt", "Rilevato download diretto di file eseguibile ad alto rischio"), Msg::new("url_audit.threat_executable")),
        ("POTENTIAL_PHISHING_DOMAIN", l.pick("Verdächtiges Phishing-Domain-Muster", "Possibile dominio di phishing con TLD ad alto rischio"), Msg::new("url_audit.threat_phishing")),
        ("URL_OBFUSCATION_ATTACK", l.pick("Verschleierte URL-Struktur", "Struttura URL offuscata con credenziali incorporate"), Msg::new("url_audit.threat_obfuscation")),
    ];
    for (re, (kind, description, msg)) in SUSPICIOUS_URL.iter().zip(descriptions) {
        if re.is_match(&url) {
            let severity = if kind.contains("PHISHING") || kind.contains("OBFUSCATION") { "CRITICAL" } else { "HIGH" };
            threats.push(json!({ "threat_type": kind, "file": url, "detail": description, "detail_msg": &msg, "severity": severity }));
            logs.push(format!("[ALARM] {description}"), Msg::new("url_audit.alarm").with("detail", msg));
        }
    }

    let mut status_code: Option<u16> = None;
    // no proxy: a proxy would resolve names itself, past the loopback check
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(std::sync::Arc::new(PublicOnly))
        .no_proxy()
        .timeout(HTTP_TIMEOUT)
        .user_agent(USER_AGENT)
        .build();
    let result: Result<(), String> = async {
        let client = client.map_err(|e| e.to_string())?;
        let mut response = fetch(&client, &url).await?;
        let status = response.status();
        status_code = Some(status.as_u16());
        let content_type = header(&response, "content-type").unwrap_or_default();
        let length_header = header(&response, "content-length");
        let server_header = header(&response, "server");
        let length = length_header.clone().unwrap_or_else(|| l.pick("unbekannt", "sconosciuto").into());
        let server = server_header.clone().unwrap_or_else(|| l.pick("verborgen", "nascosto").into());
        let reason = status.canonical_reason().unwrap_or("");
        logs.push(
            format!("[HTTP] Status: {} {reason} | Server: {server}", status.as_u16()),
            Msg::new("url_audit.http_status")
                .with("status", status.as_u16())
                .with("reason", reason)
                .with("server", server_header.map_or_else(|| Msg::new("url_audit.hidden").to_value(), Value::from)),
        );
        logs.push(
            format!("[HTTP] Content-Type: {content_type} | Content-Length: {length}"),
            Msg::new("url_audit.http_type")
                .with("type", content_type.as_str())
                .with("length", length_header.map_or_else(|| Msg::new("url_audit.unknown").to_value(), Value::from)),
        );
        let (hsts, csp) = (header(&response, "strict-transport-security").is_some(), header(&response, "content-security-policy").is_some());
        let xframe = header(&response, "x-frame-options").unwrap_or_default();
        let mark = |on: bool| if on { "✓ Aktiv".to_string() } else { "✗ Fehlt".to_string() };
        let mark_msg = |on: bool| if on { Msg::new("url_audit.header_on") } else { Msg::new("url_audit.header_off") };
        let xframe_msg = if xframe.is_empty() { Msg::new("url_audit.header_off") } else { Msg::new("url_audit.header_value").with("value", xframe.as_str()) };
        logs.push(
            format!(
                "[*] Security Headers: HSTS={}, CSP={}, X-Frame={}",
                mark(hsts), mark(csp), if xframe.is_empty() { "✗ Fehlt".to_string() } else { format!("✓ {xframe}") }
            ),
            Msg::new("url_audit.headers").with("hsts", mark_msg(hsts)).with("csp", mark_msg(csp)).with("xframe", xframe_msg),
        );

        let lower_url = url.to_lowercase();
        let lower_type = content_type.to_lowercase();
        let downloadable = DOWNLOADABLE_EXTENSIONS.iter().any(|e| lower_url.contains(e)) || DOWNLOADABLE_TYPES.iter().any(|t| lower_type.contains(t));
        if downloadable && download_sample {
            logs.push(
                format!("[PAYLOAD AUDIT] {}", l.pick(
                    "Lade Datei-Stichprobe (max. 4 MB) herunter: Analyse nur im Arbeitsspeicher, danach verworfen...",
                    "Download campione payload (max 4 MB): analisi solo in memoria, poi scartato...",
                )),
                Msg::new("url_audit.payload_download"),
            );
            let raw_name = parsed.as_ref().and_then(|u| u.path_segments()?.next_back().map(str::to_string)).filter(|n| !n.is_empty()).unwrap_or_else(|| "sample_download.bin".into());
            let safe_name: String = raw_name.chars().map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' }).collect();
            let mut data = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
                data.extend_from_slice(&chunk);
                if data.len() >= MAX_SAMPLE_BYTES {
                    data.truncate(MAX_SAMPLE_BYTES);
                    logs.push(format!("[PAYLOAD AUDIT] {}", l.pick("Stichproben-Limit von 4 MB erreicht.", "Raggiunto limite campione di 4 MB.")), Msg::new("url_audit.payload_limit"));
                    break;
                }
            }
            let size = data.len();
            let shown = format!("{url} -> {safe_name}");
            // the payload is never written to disk nor executed: it is matched in memory and
            // dropped with `data` at the end of this task; only the findings are kept
            let (sha, found) = tokio::task::spawn_blocking(move || scan_payload(&data, &safe_name, &shown, &engine))
                .await
                .map_err(|e| e.to_string())?;
            logs.push(format!("[PAYLOAD AUDIT] SHA-256: {sha} ({size} Bytes)"), Msg::new("url_audit.payload_sha").with("sha", sha.as_str()).with("size", size));
            if let Some(first) = found.first() {
                let kind = first["threat_type"].as_str().unwrap_or_default();
                logs.push(
                    format!("[KRITISCHER ALARM] {} {kind}", l.pick("Bedrohung im heruntergeladenen Payload gefunden:", "Minaccia rilevata nel payload scaricato:")),
                    Msg::new("url_audit.payload_threat").with("type", kind),
                );
                threats.extend(found.into_iter().map(|mut t| {
                    t["size"] = json!(size);
                    t
                }));
            } else {
                logs.push(format!("[OK] {}", l.pick("Keine bekannten Malware-Signaturen im Datei-Sample erkannt.", "Nessuna signature malware rilevata nel campione.")), Msg::new("url_audit.payload_clean"));
            }
            logs.push(
                format!("[PAYLOAD AUDIT] {}", l.pick("Stichprobe aus dem Arbeitsspeicher verworfen, nichts gespeichert.", "Campione scartato dalla memoria, nulla salvato su disco.")),
                Msg::new("url_audit.payload_dropped"),
            );
        }
        Ok(())
    }
    .await;
    if let Err(e) = result {
        logs.push(
            format!("[HTTP FEHLER] {} {e}", l.pick("Verbindung zum URL-Ziel fehlgeschlagen:", "Connessione al target URL non riuscita:")),
            Msg::new("url_audit.http_error").with("error", e),
        );
    }
    logs.push(
        format!("[OMNIA URL-SCAN] {} {}", l.pick("URL-Sicherheitsüberprüfung abgeschlossen. Bedrohungen:", "Audit URL completato. Minacce rilevate:"), threats.len()),
        Msg::new("url_audit.done").with("count", threats.len()),
    );
    json!({
        "status": "success", "target_type": "url", "url": url, "resolved_ip": resolved_ip, "is_private": private,
        "status_code": status_code, "scanned_count": 1, "threats_count": threats.len(), "threats": threats,
        "logs": logs.lines(), "logs_msg": logs.msgs(),
    })
}

/// SHA-256 and findings for a downloaded payload held in memory: the heuristic signatures
/// (`name` is matched as a file name) and the malware engine (hash list, YARA rules).
/// Every finding names the payload as `shown`.
fn scan_payload(data: &[u8], name: &str, shown: &str, engine: &Engine) -> (String, Vec<Value>) {
    let mut found = malware_signatures::scan_bytes(name, shown, data);
    found.extend(engine.session(|session| session.scan_bytes(data, shown)));
    (malware_signatures::sha256_bytes(data), found)
}

/// Older versions kept downloaded URL payloads with a finding in `<sandbox>/url_samples`.
/// Nothing is stored there any more: the folder is removed at start-up. Returns how many
/// files it held (0 when it does not exist).
pub fn remove_leftover_samples(sandbox_root: &Path) -> usize {
    let dir = sandbox_root.join(LEGACY_SAMPLES_DIR);
    if !dir.is_dir() {
        return 0;
    }
    let count = walk_count(&dir);
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => tracing::info!("Removed {count} stored URL payload sample(s) left by an older version in {}", dir.display()),
        Err(e) => tracing::warn!("Could not remove the old URL payload samples in {}: {e}", dir.display()),
    }
    count
}

fn walk_count(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|e| match e.file_type() {
                    Ok(t) if t.is_dir() => walk_count(&e.path()),
                    Ok(_) => 1,
                    Err(_) => 0,
                })
                .sum()
        })
        .unwrap_or(0)
}

/// `socket.gethostbyaddr(ip)[0]`; not looked up on Windows (no name shown).
#[cfg(not(unix))]
fn reverse_name(_ip: &str) -> Option<String> {
    None
}

/// `socket.gethostbyaddr(ip)[0]`
#[cfg(unix)]
fn reverse_name(ip: &str) -> Option<String> {
    let addr: IpAddr = ip.parse().ok()?;
    let socket: SocketAddr = (addr, 0).into();
    let (storage, len) = match socket {
        SocketAddr::V4(v4) => {
            // SAFETY: a zeroed sockaddr_in is valid; fields are set below.
            let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_addr.s_addr = u32::from(*v4.ip()).to_be();
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            // SAFETY: sockaddr_storage is large enough for any sockaddr.
            unsafe { std::ptr::copy_nonoverlapping(&sin as *const _ as *const u8, &mut storage as *mut _ as *mut u8, std::mem::size_of_val(&sin)) };
            (storage, std::mem::size_of::<libc::sockaddr_in>())
        }
        SocketAddr::V6(v6) => {
            // SAFETY: a zeroed sockaddr_in6 is valid; fields are set below.
            let mut sin6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_addr.s6_addr = v6.ip().octets();
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            // SAFETY: as above.
            unsafe { std::ptr::copy_nonoverlapping(&sin6 as *const _ as *const u8, &mut storage as *mut _ as *mut u8, std::mem::size_of_val(&sin6)) };
            (storage, std::mem::size_of::<libc::sockaddr_in6>())
        }
    };
    let mut host = [0 as libc::c_char; 1025];
    // SAFETY: storage holds a valid sockaddr of `len` bytes and `host` is a writable buffer.
    let rc = unsafe {
        libc::getnameinfo(&storage as *const _ as *const libc::sockaddr, len as libc::socklen_t, host.as_mut_ptr(), host.len() as libc::socklen_t, std::ptr::null_mut(), 0, libc::NI_NAMEREQD)
    };
    // SAFETY: on success getnameinfo wrote a NUL-terminated name.
    (rc == 0).then(|| unsafe { std::ffi::CStr::from_ptr(host.as_ptr()) }.to_string_lossy().into_owned())
}

async fn port_open(ip: &str, port: u16, timeout: Duration) -> Result<bool, String> {
    let target: IpAddr = ip.parse().map_err(|_| "invalid address".to_string())?;
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect((target, port))).await {
        Ok(Ok(_)) => Ok(true),
        Ok(Err(_)) | Err(_) => Ok(false),
    }
}

/// `run_local_security_audit`
pub async fn local_audit(raw_target: &str, is_de: bool) -> Value {
    let l = Labels { de: is_de };
    let target = if raw_target.is_empty() { "127.0.0.1".to_string() } else { raw_target.trim().to_string() };
    let mut logs = Logs::new();
    let mut threats: Vec<Value> = Vec::new();

    let lookup_target = target.clone();
    let ip = tokio::task::spawn_blocking(move || resolve_ipv4(&lookup_target).ok().map(|ip| ip.to_string()))
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| target.clone());
    let reverse_ip = ip.clone();
    let hostname = match tokio::task::spawn_blocking(move || reverse_name(&reverse_ip)).await.ok().flatten() {
        Some(name) => name,
        None if target != ip => target.clone(),
        None => String::new(),
    };
    let private = ip.parse::<IpAddr>().map(|a| is_private(&a)).unwrap_or(false);
    let host_param = if hostname.is_empty() { Msg::new("local_audit.no_ptr").to_value() } else { Value::from(hostname.as_str()) };
    logs.push(
        format!(
            "[LOKALER CHECK] {} {ip} ({})...",
            l.pick("Starte lokale Sicherheits- und Netzwerkanalyse auf", "Avvio analisi di sicurezza locale su"),
            if hostname.is_empty() { "Kein PTR" } else { &hostname }
        ),
        Msg::new("local_audit.start").with("ip", ip.as_str()).with("host", host_param),
    );

    let started = Instant::now();
    let latency = match port_open(&ip, 80, PROBE_TIMEOUT).await {
        Ok(true) => Some(crate::py_compat::round(started.elapsed().as_secs_f64() * 1000.0, 2)),
        Ok(false) => port_open(&ip, 22, PROBE_TIMEOUT).await.ok().map(|_| crate::py_compat::round(started.elapsed().as_secs_f64() * 1000.0, 2)),
        Err(_) => None,
    };

    let ports: [(u16, &str, &str, bool, Msg); 13] = [
        (21, "FTP", l.pick("Kritisch: Unverschlüsselte Datenübertragung", "Critico: Trasferimento file in chiaro"), true, Msg::new("local_audit.port_ftp")),
        (22, "SSH", l.pick("Sichere Remote-Konsole", "Console SSH remota"), false, Msg::new("local_audit.port_ssh")),
        (23, "Telnet", l.pick("Hochgradig unsicherer Klartext-Fernzugriff", "Telnet non cifrato ad alto rischio"), true, Msg::new("local_audit.port_telnet")),
        (53, "DNS", l.pick("DNS-Dienst", "Servizio DNS"), false, Msg::new("local_audit.port_dns")),
        (80, "HTTP", l.pick("Web-Server (Klartext)", "Web Server non cifrato"), false, Msg::new("local_audit.port_http")),
        (139, "NetBIOS", l.pick("NetBIOS Session Service (SMB)", "Sessione NetBIOS / Condivisione"), true, Msg::new("local_audit.port_netbios")),
        (443, "HTTPS", l.pick("Verschlüsselter Web-Server (TLS)", "Web Server cifrato (TLS)"), false, Msg::new("local_audit.port_https")),
        (445, "SMB", l.pick("Windows-Dateifreigabe (Ransomware-Vektor)", "Condivisione file Windows (vettore ransomware)"), true, Msg::new("local_audit.port_smb")),
        (3306, "MySQL", l.pick("Exponierte SQL-Datenbank", "Database MySQL esposto"), true, Msg::new("local_audit.port_mysql")),
        (3389, "RDP", l.pick("Remote Desktop Protocol (Ransomware-Ziel)", "Remote Desktop (bersaglio attacchi brute-force)"), true, Msg::new("local_audit.port_rdp")),
        (5432, "PostgreSQL", l.pick("Exponierte PostgreSQL-Datenbank", "Database PostgreSQL esposto"), true, Msg::new("local_audit.port_postgresql")),
        (8080, "HTTP-Alt", l.pick("Alternativer Web-Server", "Server Web Alternativo"), false, Msg::new("local_audit.port_http_alt")),
        (8443, "HTTPS-Alt", l.pick("Alternativer HTTPS-Dienst", "Server HTTPS Alternativo"), false, Msg::new("local_audit.port_https_alt")),
    ];
    // probed together, reported in Python's order
    let mut set = tokio::task::JoinSet::new();
    for (index, (port, ..)) in ports.iter().enumerate() {
        let (ip, port) = (ip.clone(), *port);
        set.spawn(async move { (index, port_open(&ip, port, PORT_TIMEOUT).await) });
    }
    let mut probes = vec![Ok(false); ports.len()];
    while let Some(Ok((index, open))) = set.join_next().await {
        probes[index] = open;
    }
    let mut open_ports = Vec::new();
    for ((port, service, description, risky, desc_msg), open) in ports.iter().zip(probes) {
        if open != Ok(true) {
            continue;
        }
        open_ports.push(json!({ "port": port, "service": service, "desc": description, "desc_msg": desc_msg, "risky": risky }));
        logs.push(
            format!("[PORT OFFEN] {port}/{service} - {description}"),
            Msg::new("local_audit.port_open").with("port", *port).with("service", *service).with("desc", desc_msg),
        );
        if *risky {
            threats.push(json!({
                "threat_type": format!("EXPOSED_{service}_PORT"),
                "file": format!("{ip}:{port}"),
                "detail": format!("{} {service} ({description})", l.pick("Exponierter Dienst auf LAN-Host:", "Porta di rete a rischio esposta su host:")),
                "detail_msg": Msg::new("local_audit.exposed").with("service", *service).with("desc", desc_msg),
                "severity": if [21, 23, 445, 3389].contains(port) { "HIGH" } else { "MEDIUM" },
            }));
        }
    }

    // Python's unverified handshake never returns certificate details: an open 443 gives {}
    let mut ssl_info = json!({});
    if open_ports.iter().any(|p| p["port"] == 443 || p["port"] == 8443) {
        let target_ip = ip.parse::<IpAddr>();
        let attempt = match target_ip {
            Ok(addr) => tokio::time::timeout(TLS_TIMEOUT, tokio::net::TcpStream::connect((addr, 443))).await.map_err(|_| "timed out".to_string()).and_then(|r| r.map_err(|e| error_text(&e))),
            Err(_) => Err("invalid address".into()),
        };
        if let Err(e) = attempt {
            ssl_info = json!({ "error": e });
        }
    }
    json!({
        "status": "success", "target": target, "ip": ip, "hostname": hostname, "is_private": private,
        "latency_ms": latency, "open_ports": open_ports, "ssl_info": ssl_info, "threats": threats,
        "logs": logs.lines(), "logs_msg": logs.msgs(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_ranges_match_python() {
        for ip in ["10.1.2.3", "192.168.50.1", "127.0.0.1", "169.254.1.1", "172.20.0.1", "203.0.113.5", "::1", "fd00::1", "fe80::1"] {
            assert!(is_private(&ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "100.64.0.1", "172.32.0.1", "2a00:1450::1"] {
            assert!(!is_private(&ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn loopback_and_link_local_targets_are_refused() {
        for ip in ["127.0.0.1", "127.9.9.9", "169.254.169.254", "0.0.0.0", "0.1.2.3", "::1", "fe80::1", "::ffff:127.0.0.1",
                   "::127.0.0.1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe"] {
            assert!(forbidden_target(&ip.parse().unwrap()), "{ip}");
        }
        // the LAN and IPv6 local addresses are what Omnia audits
        for ip in ["192.168.1.10", "10.0.0.5", "100.64.0.1", "fd00::1", "64:ff9b::808:808"] {
            assert!(!forbidden_target(&ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn leftover_samples_are_removed_once() {
        let root = std::env::temp_dir().join(format!("omnia_sandbox_{}", std::process::id()));
        let samples = root.join(LEGACY_SAMPLES_DIR);
        std::fs::create_dir_all(samples.join("nested")).unwrap();
        for name in ["url_1_a.exe", "url_2_b.sh", "nested/c.bin"] {
            std::fs::write(samples.join(name), b"x").unwrap();
        }
        std::fs::write(root.join("keep.txt"), b"x").unwrap();
        assert_eq!(remove_leftover_samples(&root), 3);
        assert!(!samples.exists() && root.join("keep.txt").exists());
        // idempotent: nothing left to remove
        assert_eq!(remove_leftover_samples(&root), 0);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn resolver_errors_read_like_python() {
        let e = resolve("nonexistent.invalid", 80).unwrap_err();
        let expected = if cfg!(target_os = "macos") { "[Errno 8] nodename nor servname provided, or not known" } else { "[Errno -2] Name or service not known" };
        assert_eq!(error_text(&e), expected);
    }

    #[tokio::test]
    async fn url_audit_sends_codes_next_to_the_old_texts() {
        let engine = || crate::malware_engine::for_root(&std::env::temp_dir(), true);
        let empty = url_audit("  ", false, false, engine()).await;
        assert_eq!((empty["message"].as_str(), empty["logs"][0].as_str()), (Some("URL non valido"), Some("[ERRORE] Nessun URL specificato")));
        assert_eq!(empty["msg"], json!({ "code": "url_audit.invalid_url", "params": {} }));
        assert_eq!(empty["logs_msg"][0]["code"], "url_audit.no_url");

        let report = url_audit("http://127.0.0.1:9/x.exe", true, false, engine()).await;
        let (logs, msgs) = (report["logs"].as_array().unwrap(), report["logs_msg"].as_array().unwrap());
        assert_eq!(logs.len(), msgs.len());
        assert_eq!(logs[0], "[OMNIA URL-SCAN] Starte URL-Audit für: http://127.0.0.1:9/x.exe");
        assert_eq!(msgs[0], json!({ "code": "url_audit.start", "params": { "url": "http://127.0.0.1:9/x.exe" } }));
        let threat = &report["threats"][0];
        assert_eq!(threat["detail"], "Direkter Download ausführbarer Dateien erkannt");
        assert_eq!(threat["detail_msg"]["code"], "url_audit.threat_executable");
        assert!(msgs.iter().any(|m| m["code"] == "url_audit.alarm" && m["params"]["detail"]["code"] == "url_audit.threat_executable"));
        assert_eq!(msgs.last().unwrap(), &json!({ "code": "url_audit.done", "params": { "count": 1 } }));
    }

    #[tokio::test]
    async fn url_audit_does_not_reach_this_machine() {
        // a literal address, an IPv6 one and a name that resolves to loopback
        for target in ["http://127.0.0.1:8000/api/users", "http://[::1]:8000/", "http://localhost:8000/api/users"] {
            let report = url_audit(target, true, true, crate::malware_engine::for_root(&std::env::temp_dir(), true)).await;
            assert_eq!(report["status_code"], Value::Null, "{target}");
            assert!(report["logs"].as_array().unwrap().iter().any(|l| l.as_str().unwrap().contains("not allowed")), "{target}");
        }
    }
}
