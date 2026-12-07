// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! A minimal WS-Management (WinRM) client over HTTPS: create a shell, run one command of the
//! fixed allow-list (`defender.rs`), read its output, close the shell. Basic authentication over
//! HTTPS only (local accounts); NTLM/Kerberos are not implemented: domain PCs use the agent or a
//! local account.
//!
//! The certificate is trusted either through the public roots (reqwest's default) or, when the
//! Admin pinned one, only by its SHA-256 fingerprint. A refused certificate comes back with the
//! fingerprint the PC presented, so the Admin can compare and pin it.
//!
//! Every failure is a fixed code (`WinrmError::code`), never text from the PC.

use crate::service_checks::{self, Policy};
use base64::Engine;
use rand::RngCore;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

pub const DEFAULT_PORT: u16 = 5986;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// One WS-Man request (a Receive waits up to `OPERATION_TIMEOUT_SECS` on the PC side).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(90);
const OPERATION_TIMEOUT_SECS: u32 = 60;
/// Pause before the next Receive when the PC answered at once without new output.
const RECEIVE_PAUSE: Duration = Duration::from_secs(1);
/// The certificate-reading handshake gives up after this, also inside its blocking thread.
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);
/// Addresses tried for the certificate-reading handshake at most.
const HANDSHAKE_ADDRS: usize = 2;
/// A response body larger than this is refused (Defender output is a few KB).
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Command output (stdout) kept at most.
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const USER_AGENT: &str = "Omnia-Network-WinRM/1.0";
/// Ports a Windows PC that is on usually answers (RPC, SMB): used only to tell "firewall" from "off".
const ALIVE_PORTS: [u16; 2] = [135, 445];
/// WS-Man fault code of a Receive that simply waited `OPERATION_TIMEOUT_SECS` without output.
const FAULT_OPERATION_TIMEOUT: &str = "2150858793";
const FAULT_ACCESS_DENIED: &str = "5";

/// Why a WinRM call failed: fixed codes, translated by the frontend (`winrm.error.<code>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinrmError {
    /// The address is not allowed (loopback, link-local, metadata) or does not resolve.
    TargetNotAllowed,
    DnsFailed,
    /// Port 5986 answered with a reset: WinRM over HTTPS is off or not listening.
    Refused,
    /// No route to the PC (network or host unreachable).
    NoRoute,
    /// Port 5986 does not answer but the PC answers on other ports: a firewall drops WinRM.
    FirewallBlocked,
    /// Nothing answers: the PC is off, unreachable, or a firewall drops everything.
    Unreachable,
    /// The certificate is not trusted; carries the fingerprint the PC presented (when read).
    CertificateInvalid(Option<String>),
    /// The pinned fingerprint does not match the presented certificate.
    CertificateChanged(Option<String>),
    TlsFailed,
    /// HTTP 401: user name or password wrong, or Basic authentication off on the PC.
    WrongCredentials,
    /// The account logged in but may not use WinRM / run the command.
    AccessDenied,
    /// The request ran out of time after the connection was made.
    Timeout,
    /// WinRM answered with a fault we do not interpret.
    Fault,
    /// The command ran but Defender's cmdlets failed (Defender missing or replaced by another antivirus).
    DefenderUnavailable,
    /// The answer could not be read.
    BadResponse,
    /// The stored password could not be opened (secret key changed or lost): nothing was sent.
    CredentialsUnreadable,
}

impl WinrmError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::TargetNotAllowed => "target_not_allowed",
            Self::DnsFailed => "dns_failed",
            Self::Refused => "winrm_refused",
            Self::NoRoute => "no_route",
            Self::FirewallBlocked => "firewall_blocked",
            Self::Unreachable => "pc_unreachable",
            Self::CertificateInvalid(_) => "certificate_invalid",
            Self::CertificateChanged(_) => "certificate_changed",
            Self::TlsFailed => "tls_failed",
            Self::WrongCredentials => "wrong_credentials",
            Self::AccessDenied => "access_denied",
            Self::Timeout => "timeout",
            Self::Fault => "winrm_fault",
            Self::DefenderUnavailable => "defender_unavailable",
            Self::BadResponse => "bad_response",
            Self::CredentialsUnreadable => "credentials_unreadable",
        }
    }

    /// The fingerprint the PC presented, for certificate errors.
    pub fn presented_fingerprint(&self) -> Option<&str> {
        match self {
            Self::CertificateInvalid(f) | Self::CertificateChanged(f) => f.as_deref(),
            _ => None,
        }
    }
}

/// Where and how to connect. `password` is in clear only in memory, for the call.
#[derive(Clone)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    /// Lower-case hex SHA-256 of the PC's certificate, when pinned.
    pub pinned_sha256: Option<String>,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target").field("host", &self.host).field("port", &self.port).field("username", &self.username).finish_non_exhaustive()
    }
}

/// The output of one command.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CommandOutput {
    pub stdout: String,
    pub exit_code: Option<i64>,
    /// stderr had content (never kept: it is text from the PC).
    pub had_stderr: bool,
}

/// A fingerprint as typed (with or without colons/spaces), normalised to lower-case hex.
pub fn normalize_fingerprint(raw: &str) -> Option<String> {
    let hex: String = raw.chars().filter(|c| !matches!(c, ':' | ' ' | '-')).collect::<String>().to_ascii_lowercase();
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hex)
}

pub fn fingerprint_of(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

// ---------- TLS: pinned certificate ----------

/// Accepts exactly the pinned certificate (signatures are still checked); records what it saw.
#[derive(Debug)]
struct PinnedCertificate {
    provider: Arc<rustls::crypto::CryptoProvider>,
    /// None: accept any certificate (used only to read the fingerprint, never to send data).
    pin: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let presented = fingerprint_of(end_entity.as_ref());
        *self.seen.lock().unwrap_or_else(|p| p.into_inner()) = Some(presented.clone());
        match &self.pin {
            Some(pin) if *pin != presented => Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure)),
            _ => Ok(rustls::client::danger::ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn pinned_config(pin: Option<String>, seen: Arc<Mutex<Option<String>>>) -> Result<rustls::ClientConfig, WinrmError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|_| WinrmError::TlsFailed)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertificate { provider, pin, seen }))
        .with_no_client_auth())
}

/// Only the TLS handshake, to read the certificate the PC presents (nothing is sent after it).
async fn presented_certificate(addrs: &[SocketAddr], host: &str) -> Option<String> {
    let seen = Arc::new(Mutex::new(None));
    let config = pinned_config(None, seen.clone()).ok()?;
    let name = server_name(host)?;
    let addrs = addrs.to_vec();
    let handshake = tokio::task::spawn_blocking(move || {
        // the thread itself stops at the deadline: it never outlives the caller's timeout by much
        let started = Instant::now();
        let mut socket = addrs.iter().take(HANDSHAKE_ADDRS).find_map(|a| std::net::TcpStream::connect_timeout(a, CONNECT_TIMEOUT).ok())?;
        let left = HANDSHAKE_DEADLINE.checked_sub(started.elapsed())?.max(Duration::from_millis(100));
        socket.set_read_timeout(Some(left.min(CONNECT_TIMEOUT))).ok()?;
        socket.set_write_timeout(Some(left.min(CONNECT_TIMEOUT))).ok()?;
        let mut tls = rustls::ClientConnection::new(Arc::new(config), name).ok()?;
        for _ in 0..32 {
            if !tls.is_handshaking() || started.elapsed() >= HANDSHAKE_DEADLINE {
                break;
            }
            match tls.complete_io(&mut socket) {
                Ok((0, 0)) | Err(_) => break,
                Ok(_) => {}
            }
        }
        Some(())
    });
    let _ = tokio::time::timeout(HANDSHAKE_DEADLINE, handshake).await;
    let fingerprint = seen.lock().unwrap_or_else(|p| p.into_inner()).clone();
    fingerprint
}

fn server_name(host: &str) -> Option<rustls::pki_types::ServerName<'static>> {
    match host.parse::<IpAddr>() {
        Ok(ip) => Some(rustls::pki_types::ServerName::from(ip)),
        Err(_) => rustls::pki_types::ServerName::try_from(host.to_string()).ok(),
    }
}

// ---------- reachability ----------

/// Connects to the WinRM port once before any HTTP, to name the failure precisely.
async fn probe(addrs: &[SocketAddr]) -> Result<(), WinrmError> {
    let mut timed_out = false;
    let mut last = WinrmError::Unreachable;
    for addr in addrs {
        match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(e)) => {
                last = match e.kind() {
                    std::io::ErrorKind::ConnectionRefused => WinrmError::Refused,
                    std::io::ErrorKind::HostUnreachable | std::io::ErrorKind::NetworkUnreachable => WinrmError::NoRoute,
                    std::io::ErrorKind::TimedOut => {
                        timed_out = true;
                        WinrmError::Unreachable
                    }
                    _ => WinrmError::Unreachable,
                }
            }
            Err(_) => timed_out = true,
        }
    }
    if last == WinrmError::Refused || last == WinrmError::NoRoute {
        return Err(last);
    }
    if timed_out && pc_answers_elsewhere(addrs[0].ip()).await {
        return Err(WinrmError::FirewallBlocked);
    }
    Err(WinrmError::Unreachable)
}

/// Whether the PC answers (accepts or resets) on a port Windows usually has: then it is on and
/// only the WinRM port is dropped.
async fn pc_answers_elsewhere(ip: IpAddr) -> bool {
    for port in ALIVE_PORTS {
        match tokio::time::timeout(PROBE_TIMEOUT, tokio::net::TcpStream::connect(SocketAddr::new(ip, port))).await {
            Ok(Ok(_)) => return true,
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => return true,
            _ => {}
        }
    }
    false
}

// ---------- SOAP ----------

const NS: &str = r#"xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell""#;
const RESOURCE_CMD: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd";
const ACTION_CREATE: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create";
const ACTION_DELETE: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete";
const ACTION_COMMAND: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command";
const ACTION_RECEIVE: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive";
const ACTION_SIGNAL: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal";
const SIGNAL_TERMINATE: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/signal/terminate";
const STATE_DONE: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done";

fn message_id() -> String {
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    let h = hex::encode(b);
    format!("uuid:{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// Escapes text placed in XML (only our own ids and the endpoint URL ever go in).
fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn envelope(endpoint: &str, action: &str, shell_id: Option<&str>, options: &str, body: &str) -> String {
    let selector = shell_id
        .map(|id| format!(r#"<w:SelectorSet><w:Selector Name="ShellId">{}</w:Selector></w:SelectorSet>"#, xml_escape(id)))
        .unwrap_or_default();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope {NS}><s:Header><a:To>{to}</a:To><w:ResourceURI s:mustUnderstand="true">{RESOURCE_CMD}</w:ResourceURI><a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo><a:Action s:mustUnderstand="true">{action}</a:Action><w:MaxEnvelopeSize s:mustUnderstand="true">512000</w:MaxEnvelopeSize><a:MessageID>{id}</a:MessageID><w:Locale xml:lang="en-US" s:mustUnderstand="false"/><w:OperationTimeout>PT{OPERATION_TIMEOUT_SECS}S</w:OperationTimeout>{selector}{options}</s:Header><s:Body>{body}</s:Body></s:Envelope>"#,
        to = xml_escape(endpoint),
        id = message_id(),
    )
}

/// The PowerShell command line for a fixed script: `-EncodedCommand` takes Base64 of UTF-16LE.
pub fn powershell_arguments(script: &str) -> String {
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    format!("-NoLogo -NoProfile -NonInteractive -EncodedCommand {}", base64::engine::general_purpose::STANDARD.encode(utf16))
}

static ELEMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<(?:[A-Za-z0-9_]+:)?(ShellId|CommandId|Stream|CommandState|ExitCode|Selector|WSManFault|Value)\b([^>]*?)(?:/>|>(?:([^<]*)</(?:[A-Za-z0-9_]+:)?(?:ShellId|CommandId|Stream|CommandState|ExitCode|Selector|WSManFault|Value)>)?)"#).unwrap()
});
static ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"([A-Za-z]+)="([^"]*)""#).unwrap());

/// What we read from a WS-Man answer (prefix-agnostic: only local names are matched).
#[derive(Debug, Default, PartialEq)]
pub struct Parsed {
    pub shell_id: Option<String>,
    pub command_id: Option<String>,
    pub stdout_b64: Vec<String>,
    pub stderr: bool,
    pub done: bool,
    pub exit_code: Option<i64>,
    pub fault_code: Option<String>,
}

fn attribute<'a>(attrs: &'a str, name: &str) -> Option<&'a str> {
    ATTRIBUTE.captures_iter(attrs).find(|c| c.get(1).is_some_and(|n| n.as_str() == name)).and_then(|c| c.get(2)).map(|m| m.as_str())
}

pub fn parse_response(xml: &str) -> Parsed {
    let mut out = Parsed::default();
    for c in ELEMENT.captures_iter(xml) {
        let attrs = c.get(2).map_or("", |m| m.as_str());
        let text = c.get(3).map_or("", |m| m.as_str()).trim();
        match &c[1] {
            "ShellId" if out.shell_id.is_none() && !text.is_empty() => out.shell_id = Some(text.to_string()),
            "Selector" if out.shell_id.is_none() && attribute(attrs, "Name") == Some("ShellId") && !text.is_empty() => out.shell_id = Some(text.to_string()),
            "CommandId" if !text.is_empty() => out.command_id = Some(text.to_string()),
            "Stream" => match attribute(attrs, "Name") {
                Some("stdout") if !text.is_empty() => out.stdout_b64.push(text.to_string()),
                Some("stderr") if !text.is_empty() => out.stderr = true,
                _ => {}
            },
            "CommandState" => out.done |= attribute(attrs, "State") == Some(STATE_DONE),
            "ExitCode" => out.exit_code = text.parse().ok(),
            "WSManFault" => out.fault_code = attribute(attrs, "Code").map(str::to_string),
            _ => {}
        }
    }
    out
}

// ---------- session ----------

/// One connection to one PC: the HTTP client bound to the checked addresses.
pub struct Session {
    client: reqwest::Client,
    endpoint: String,
    username: String,
    password: String,
    pinned: bool,
    addrs: Vec<SocketAddr>,
    host: String,
}

impl Session {
    /// Resolves and checks the address, probes the port, builds the client.
    pub async fn open(target: &Target, policy: Policy) -> Result<Session, WinrmError> {
        let addrs = service_checks::resolve_pinned(&target.host, target.port, policy).await.map_err(|e| match e {
            "target_not_allowed" => WinrmError::TargetNotAllowed,
            _ => WinrmError::DnsFailed,
        })?;
        probe(&addrs).await?;
        let mut builder = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent(USER_AGENT)
            .pool_max_idle_per_host(1);
        if let Some(pin) = &target.pinned_sha256 {
            builder = builder.use_preconfigured_tls(pinned_config(Some(pin.clone()), Arc::new(Mutex::new(None)))?);
        }
        let host_part = match target.host.parse::<IpAddr>() {
            Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
            Ok(ip) => ip.to_string(),
            Err(_) => {
                builder = builder.resolve_to_addrs(&target.host, &addrs);
                target.host.clone()
            }
        };
        let client = builder.build().map_err(|_| WinrmError::TlsFailed)?;
        Ok(Session {
            client,
            endpoint: format!("https://{host_part}:{}/wsman", target.port),
            username: target.username.clone(),
            password: target.password.clone(),
            pinned: target.pinned_sha256.is_some(),
            addrs,
            host: target.host.clone(),
        })
    }

    async fn post(&self, xml: String) -> Result<Parsed, WinrmError> {
        let sent = self
            .client
            .post(&self.endpoint)
            .basic_auth(&self.username, Some(&self.password))
            .header("content-type", "application/soap+xml;charset=UTF-8")
            .body(xml)
            .send()
            .await;
        let mut response = match sent {
            Ok(r) => r,
            Err(e) => return Err(self.transport_error(&e).await),
        };
        let status = response.status().as_u16();
        if status == 401 {
            return Err(WinrmError::WrongCredentials);
        }
        let mut body = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                        return Err(WinrmError::BadResponse);
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(e) if e.is_timeout() => return Err(WinrmError::Timeout),
                Err(_) => return Err(WinrmError::BadResponse),
            }
        }
        let parsed = parse_response(&String::from_utf8_lossy(&body));
        if status == 200 {
            return Ok(parsed);
        }
        match parsed.fault_code.as_deref() {
            Some(FAULT_OPERATION_TIMEOUT) => Ok(parsed),
            Some(FAULT_ACCESS_DENIED) => Err(WinrmError::AccessDenied),
            _ if status == 403 => Err(WinrmError::AccessDenied),
            Some(_) => Err(WinrmError::Fault),
            None => Err(WinrmError::BadResponse),
        }
    }

    async fn transport_error(&self, e: &reqwest::Error) -> WinrmError {
        if let Some(tls) = rustls_error(e) {
            return match tls {
                rustls::Error::InvalidCertificate(_) => {
                    let presented = presented_certificate(&self.addrs, &self.host).await;
                    if self.pinned {
                        WinrmError::CertificateChanged(presented)
                    } else {
                        WinrmError::CertificateInvalid(presented)
                    }
                }
                _ => WinrmError::TlsFailed,
            };
        }
        if e.is_timeout() {
            WinrmError::Timeout
        } else if e.is_connect() {
            WinrmError::TlsFailed
        } else {
            WinrmError::BadResponse
        }
    }

    /// Runs `powershell.exe` with a fixed script and collects its output. `max_wait` bounds the
    /// whole command (a Defender scan runs minutes).
    pub async fn run_powershell(&self, script: &'static str, max_wait: Duration) -> Result<CommandOutput, WinrmError> {
        let options = r#"<w:OptionSet><w:Option Name="WINRS_NOPROFILE">TRUE</w:Option><w:Option Name="WINRS_CODEPAGE">65001</w:Option></w:OptionSet>"#;
        let create = envelope(&self.endpoint, ACTION_CREATE, None, options, "<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>");
        let shell_id = self.post(create).await?.shell_id.ok_or(WinrmError::BadResponse)?;
        let result = self.run_in_shell(&shell_id, script, max_wait).await;
        let delete = envelope(&self.endpoint, ACTION_DELETE, Some(&shell_id), "", "");
        if let Err(e) = self.post(delete).await {
            tracing::debug!("winrm: shell not deleted: {}", e.code());
        }
        result
    }

    async fn run_in_shell(&self, shell_id: &str, script: &'static str, max_wait: Duration) -> Result<CommandOutput, WinrmError> {
        let options = r#"<w:OptionSet><w:Option Name="WINRS_CONSOLEMODE_STDIN">TRUE</w:Option><w:Option Name="WINRS_SKIP_CMD_SHELL">TRUE</w:Option></w:OptionSet>"#;
        let body = format!(
            "<rsp:CommandLine><rsp:Command>powershell.exe</rsp:Command><rsp:Arguments>{}</rsp:Arguments></rsp:CommandLine>",
            powershell_arguments(script)
        );
        let command_id = self.post(envelope(&self.endpoint, ACTION_COMMAND, Some(shell_id), options, &body)).await?.command_id.ok_or(WinrmError::BadResponse)?;
        let started = Instant::now();
        let mut stdout = Vec::new();
        let mut output = CommandOutput::default();
        loop {
            let receive = format!(r#"<rsp:Receive><rsp:DesiredStream CommandId="{}">stdout stderr</rsp:DesiredStream></rsp:Receive>"#, xml_escape(&command_id));
            let asked = Instant::now();
            let parsed = self.post(envelope(&self.endpoint, ACTION_RECEIVE, Some(shell_id), "", &receive)).await?;
            // a PC that answers at once with nothing new is not asked again in a tight loop
            if !parsed.done && parsed.stdout_b64.is_empty() && asked.elapsed() < RECEIVE_PAUSE {
                tokio::time::sleep(RECEIVE_PAUSE).await;
            }
            for chunk in &parsed.stdout_b64 {
                let bytes = base64::engine::general_purpose::STANDARD.decode(chunk).map_err(|_| WinrmError::BadResponse)?;
                if stdout.len() + bytes.len() > MAX_OUTPUT_BYTES {
                    return Err(WinrmError::BadResponse);
                }
                stdout.extend_from_slice(&bytes);
            }
            output.had_stderr |= parsed.stderr;
            if parsed.done {
                output.exit_code = parsed.exit_code;
                break;
            }
            if started.elapsed() > max_wait {
                let signal = format!(r#"<rsp:Signal CommandId="{}"><rsp:Code>{SIGNAL_TERMINATE}</rsp:Code></rsp:Signal>"#, xml_escape(&command_id));
                let _ = self.post(envelope(&self.endpoint, ACTION_SIGNAL, Some(shell_id), "", &signal)).await;
                return Err(WinrmError::Timeout);
            }
        }
        output.stdout = String::from_utf8_lossy(&stdout).into_owned();
        Ok(output)
    }
}

/// The rustls error inside a reqwest error, if the failure was TLS.
fn rustls_error(e: &reqwest::Error) -> Option<rustls::Error> {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    // bounded walk; an io::Error's source() skips the error it wraps, so step into get_ref() instead
    for _ in 0..16 {
        let err = source?;
        if let Some(tls) = err.downcast_ref::<rustls::Error>() {
            return Some(tls.clone());
        }
        source = match err.downcast_ref::<std::io::Error>().and_then(|io| io.get_ref()) {
            Some(inner) => Some(inner as &(dyn std::error::Error + 'static)),
            None => err.source(),
        };
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_normalise_from_any_common_form() {
        let hex = "AB".repeat(32);
        let colons = hex.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(":");
        assert_eq!(normalize_fingerprint(&colons), Some("ab".repeat(32)));
        assert_eq!(normalize_fingerprint(&hex.to_lowercase()), Some("ab".repeat(32)));
        assert_eq!(normalize_fingerprint("abcd"), None);
        assert_eq!(normalize_fingerprint(&"zz".repeat(32)), None);
    }

    #[test]
    fn encoded_command_is_utf16le_base64() {
        let args = powershell_arguments("Get-Date");
        let b64 = args.rsplit(' ').next().unwrap();
        let bytes = base64::engine::general_purpose::STANDARD.decode(b64).unwrap();
        assert_eq!(bytes, b"G\0e\0t\0-\0D\0a\0t\0e\0");
        assert!(args.starts_with("-NoLogo -NoProfile -NonInteractive -EncodedCommand "));
    }

    #[test]
    fn responses_are_read_by_local_name() {
        let xml = r#"<s:Envelope><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="C1">aGVsbG8=</rsp:Stream><rsp:Stream Name="stderr" CommandId="C1">ZXJy</rsp:Stream><rsp:Stream Name="stdout" CommandId="C1" End="true"></rsp:Stream><rsp:CommandState CommandId="C1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>"#;
        let p = parse_response(xml);
        assert_eq!(p.stdout_b64, vec!["aGVsbG8=".to_string()]);
        assert!(p.stderr && p.done);
        assert_eq!(p.exit_code, Some(0));
        let shell = parse_response(r#"<x:Shell><x:ShellId>ABC-1</x:ShellId></x:Shell>"#);
        assert_eq!(shell.shell_id.as_deref(), Some("ABC-1"));
        let fault = parse_response(r#"<f:WSManFault xmlns:f="x" Code="2150858793" Machine="pc"><f:Message>t</f:Message></f:WSManFault>"#);
        assert_eq!(fault.fault_code.as_deref(), Some(FAULT_OPERATION_TIMEOUT));
    }

    #[test]
    fn envelopes_carry_the_action_and_the_shell() {
        let xml = envelope("https://pc:5986/wsman", ACTION_RECEIVE, Some("S<1>"), "", "<b/>");
        assert!(xml.contains(ACTION_RECEIVE));
        assert!(xml.contains(r#"<w:Selector Name="ShellId">S&lt;1&gt;</w:Selector>"#));
        assert!(xml.contains("<s:Body><b/></s:Body>"));
    }

    #[test]
    fn the_password_never_appears_in_debug_output() {
        let target = Target { host: "pc".into(), port: 5986, username: "omnia".into(), password: "s3cret!".into(), pinned_sha256: None };
        assert!(!format!("{target:?}").contains("s3cret"));
    }
}
