// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The certificates of Omnia's built-in HTTPS, in `data/tls/` (session 4n B).
//!
//! - `ca.crt` / `ca.key`: Omnia's local certificate authority (10 years). The person installs
//!   `ca.crt` once on each PC or phone; from then on the browser trusts every server certificate it
//!   signs, also after a renewal.
//! - `omnia-server.crt` / `omnia-server.key`: the server certificate the CA signs, at most 397
//!   days (Safari and iOS refuse a longer one even with the CA installed), for this machine's name,
//!   `localhost`, `127.0.0.1`, `::1` and every local non-loopback address. Made again at start when
//!   it expires within 30 days, when an address it does not name appeared, or when the CA changed.
//! - `server.crt` / `server.key`: a certificate of the person's own (a company CA, a public one).
//!   When both files exist they are used as they are and nothing is created or renewed.
//!
//! Keys are ECDSA P-256, written owner-only (0600 in a 0700 folder; Windows: DPAPI-sealed with an
//! owner-only ACL, like the other key files of `key_protect`).

use crate::key_protect;
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType, SerialNumber};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use time::{Duration, OffsetDateTime};

/// Extra names and addresses for the server certificate (comma separated).
pub const NAMES_ENV: &str = "OMNIA_TLS_NAMES";
/// Folder of the certificates, relative to the project root (never committed: `data/` is ignored).
pub const TLS_DIR: &str = "data/tls";
pub const CA_CERT: &str = "ca.crt";
pub const CA_KEY: &str = "ca.key";
pub const SERVER_CERT: &str = "omnia-server.crt";
pub const SERVER_KEY: &str = "omnia-server.key";
/// The person's own certificate: used as it is when both files exist.
pub const USER_CERT: &str = "server.crt";
pub const USER_KEY: &str = "server.key";

const CA_DAYS: i64 = 3650;
/// Apple's limit is 398 days from notBefore; one day of margin.
pub const SERVER_DAYS: i64 = 397;
/// A certificate that expires sooner than this is made again at start.
pub const RENEW_BEFORE_DAYS: i64 = 30;
/// notBefore slightly in the past: a client whose clock is a little behind still accepts it.
const BACKDATE: Duration = Duration::hours(1);
/// Docker hosts can have dozens of bridges: the certificate names at most this many addresses.
const MAX_ADDRESSES: usize = 32;
/// A certificate or key file larger than this is not read.
const MAX_FILE_BYTES: u64 = 256 * 1024;

/// Where the certificate in use comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Made by Omnia and signed by its local CA.
    Omnia,
    /// `server.crt` / `server.key` placed by the person.
    User,
}

/// What the HTTPS card shows, and what the agent scripts pin.
#[derive(Debug, Clone)]
pub struct Info {
    pub source: Source,
    /// The local CA as a PEM file (Omnia source only).
    pub ca_pem: Option<String>,
    /// SHA-256 of that file as served (the agent scripts compare exactly this).
    pub ca_sha256: Option<String>,
    /// SHA-256 of the CA certificate (DER), as browsers and certificate viewers show it.
    pub ca_der_sha256: Option<String>,
    pub ca_not_after: Option<i64>,
    pub cert_not_after: i64,
    /// DNS names and addresses the server certificate is valid for.
    pub names: Vec<String>,
}

/// The certificate chain and key rustls serves, with the facts about them.
pub struct Loaded {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub info: Info,
}

/// The names a new server certificate is made for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    pub dns: Vec<String>,
    pub ips: Vec<IpAddr>,
}

impl Wanted {
    /// This machine: its name (and `<name>.local` for mDNS), `localhost`, the loopback addresses
    /// and every local address that is not loopback, link-local or unspecified.
    pub fn this_machine() -> Self {
        let mut dns = vec!["localhost".to_string()];
        let host = crate::platform::hostname().to_ascii_lowercase();
        if is_dns_name(&host) && host != "localhost" {
            if !host.contains('.') {
                dns.push(format!("{host}.local"));
            }
            dns.insert(0, host);
        }
        let mut ips = vec![IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)];
        ips.extend(local_addresses());
        Self::new(dns, ips)
    }

    /// [`Wanted::this_machine`] plus the names and addresses of `OMNIA_TLS_NAMES` (comma
    /// separated): the host's name and address when Omnia runs in a container, a DNS alias, the
    /// public address of a port forwarding. Entries that are neither are logged and skipped.
    pub fn this_machine_and(extra: &str) -> Self {
        let mut wanted = Self::this_machine();
        for entry in extra.split(',').map(|e| e.trim().trim_matches(|c| c == '[' || c == ']')).filter(|e| !e.is_empty()) {
            if let Ok(ip) = entry.parse::<IpAddr>() {
                wanted.ips.push(ip.to_canonical());
            } else if is_dns_name(&entry.to_ascii_lowercase()) {
                wanted.dns.push(entry.to_ascii_lowercase());
            } else {
                tracing::warn!("{NAMES_ENV}: '{entry}' is neither a host name nor an IP address, ignored");
            }
        }
        Self::new(wanted.dns, wanted.ips)
    }

    pub fn new(dns: Vec<String>, ips: Vec<IpAddr>) -> Self {
        let mut dns_seen: Vec<String> = Vec::new();
        for name in dns {
            if !dns_seen.contains(&name) {
                dns_seen.push(name);
            }
        }
        let mut ips_seen: Vec<IpAddr> = Vec::new();
        for ip in ips.into_iter().map(|ip| ip.to_canonical()) {
            if !ips_seen.contains(&ip) && ips_seen.len() < MAX_ADDRESSES + 2 {
                ips_seen.push(ip);
            }
        }
        Self { dns: dns_seen, ips: ips_seen }
    }

    /// Every name and address as text, as the HTTPS card lists them.
    fn labels(&self) -> Vec<String> {
        self.dns.iter().cloned().chain(self.ips.iter().map(IpAddr::to_string)).collect()
    }
}

/// A host name usable in a certificate: letters, digits and hyphens in dot-separated labels.
fn is_dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

/// Addresses a client can reach this machine on (not loopback, link-local or unspecified).
fn local_addresses() -> Vec<IpAddr> {
    let Ok(networks) = sysinfo::Networks::new_with_refreshed_list() else {
        return Vec::new();
    };
    let mut found: Vec<IpAddr> = networks.values().flat_map(|data| data.ip_networks().iter().map(|n| n.addr.to_canonical())).filter(|ip| reachable(*ip)).collect();
    found.sort();
    found.dedup();
    found.truncate(MAX_ADDRESSES);
    found
}

fn reachable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !(v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() || v4.is_broadcast() || v4.is_multicast()),
        IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || (v6.segments()[0] & 0xffc0) == 0xfe80),
    }
}

fn read_small(path: &Path) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{} not readable: {e}", path.display()))?;
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return Err(format!("{} is not a certificate or key file", path.display()));
    }
    std::fs::read(path).map_err(|e| format!("{} not readable: {e}", path.display()))
}

fn read_key(path: &Path) -> Result<String, String> {
    let stored = read_small(path)?;
    let plain = key_protect::unwrap(&stored).map_err(|e| format!("{}: {e}", path.display()))?;
    String::from_utf8(plain).map_err(|_| format!("{} is not a PEM key", path.display()))
}

/// Writes `bytes` to `path` through a temporary file; keys are written owner-only.
fn write_file(path: &Path, bytes: &[u8], private: bool) -> Result<(), String> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let stored = if private { key_protect::wrap(bytes)? } else { bytes.to_vec() };
    {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(if private { 0o600 } else { 0o644 });
        }
        let mut file = options.open(&tmp).map_err(|e| format!("{} not written: {e}", tmp.display()))?;
        file.write_all(&stored).and_then(|()| file.sync_all()).map_err(|e| format!("{} not written: {e}", tmp.display()))?;
    }
    if private {
        key_protect::restrict_file(&tmp)?;
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{} not written: {e}", path.display())
    })
}

/// PEM blocks of `kind` (`CERTIFICATE`) in `text`, as DER.
fn pem_blocks(text: &str, kind: &str) -> Vec<Vec<u8>> {
    let begin = format!("-----BEGIN {kind}-----");
    let end = format!("-----END {kind}-----");
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(&begin) {
        let after = &rest[start + begin.len()..];
        let Some(stop) = after.find(&end) else { break };
        let body: String = after[..stop].chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(der) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body) {
            out.push(der);
        }
        rest = &after[stop + end.len()..];
    }
    out
}

/// The private key of a PEM file: PKCS#8, SEC1 (EC) or PKCS#1 (RSA).
fn private_key(pem: &str) -> Option<PrivateKeyDer<'static>> {
    use rustls::pki_types::{PrivatePkcs1KeyDer, PrivateSec1KeyDer};
    if let Some(der) = pem_blocks(pem, "PRIVATE KEY").into_iter().next() {
        return Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)));
    }
    if let Some(der) = pem_blocks(pem, "EC PRIVATE KEY").into_iter().next() {
        return Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der)));
    }
    pem_blocks(pem, "RSA PRIVATE KEY").into_iter().next().map(|der| PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)))
}

/// Facts read back from a certificate.
struct Parsed {
    not_after: i64,
    subject_cn: String,
    subject_raw: Vec<u8>,
    issuer_raw: Vec<u8>,
    dns: Vec<String>,
    ips: Vec<IpAddr>,
}

fn parse(der: &[u8]) -> Option<Parsed> {
    use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let subject_cn = cert.subject().iter_common_name().next().and_then(|cn| cn.as_str().ok()).unwrap_or_default().to_string();
    let (mut dns, mut ips) = (Vec::new(), Vec::new());
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::DNSName(n) => dns.push(n.to_ascii_lowercase()),
                GeneralName::IPAddress(b) if b.len() == 4 => ips.push(IpAddr::from(<[u8; 4]>::try_from(*b).ok()?)),
                GeneralName::IPAddress(b) if b.len() == 16 => ips.push(IpAddr::from(<[u8; 16]>::try_from(*b).ok()?).to_canonical()),
                _ => {}
            }
        }
    }
    Some(Parsed {
        not_after: cert.validity().not_after.timestamp(),
        subject_cn,
        subject_raw: cert.subject().as_raw().to_vec(),
        issuer_raw: cert.issuer().as_raw().to_vec(),
        dns,
        ips,
    })
}

fn random_serial() -> SerialNumber {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    // positive and never shortened by a leading zero
    bytes[0] = (bytes[0] & 0x7f) | 0x40;
    SerialNumber::from_slice(&bytes)
}

fn ca_params(common_name: &str, now: OffsetDateTime) -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "Omnia");
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    params.not_before = now - BACKDATE;
    params.not_after = now + Duration::days(CA_DAYS);
    params.serial_number = Some(random_serial());
    params
}

/// The local CA: the key and an rcgen certificate able to sign (rebuilt from the stored subject
/// name when it already exists), its PEM file and the raw subject the signed certificates must name.
struct Ca {
    key: KeyPair,
    cert: rcgen::Certificate,
    pem: String,
    subject_raw: Vec<u8>,
    not_after: i64,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn load_ca(dir: &Path, now: OffsetDateTime) -> Result<Option<Ca>, String> {
    let (cert_path, key_path) = (dir.join(CA_CERT), dir.join(CA_KEY));
    if !cert_path.exists() || !key_path.exists() {
        return Ok(None);
    }
    let pem = String::from_utf8(read_small(&cert_path)?).map_err(|_| format!("{} is not PEM", cert_path.display()))?;
    let Some(der) = pem_blocks(&pem, "CERTIFICATE").into_iter().next() else { return Ok(None) };
    let Some(parsed) = parse(&der) else { return Ok(None) };
    if parsed.not_after - now.unix_timestamp() < RENEW_BEFORE_DAYS * 86_400 {
        tracing::warn!("HTTPS: the local CA expires within {RENEW_BEFORE_DAYS} days, a new one is made (install the new ca.crt on the clients)");
        return Ok(None);
    }
    let key = KeyPair::from_pem(&read_key(&key_path)?).map_err(|e| format!("{}: {e}", key_path.display()))?;
    let cert = ca_params(&parsed.subject_cn, now).self_signed(&key).map_err(|e| format!("local CA not usable: {e}"))?;
    // the rebuilt subject must be byte-identical, or certificates signed now would not chain
    if parse(cert.der()).map(|p| p.subject_raw) != Some(parsed.subject_raw.clone()) {
        tracing::warn!("HTTPS: {} was not made by Omnia, a new local CA is made", cert_path.display());
        return Ok(None);
    }
    Ok(Some(Ca { key, cert, pem, subject_raw: parsed.subject_raw, not_after: parsed.not_after }))
}

fn create_ca(dir: &Path, now: OffsetDateTime) -> Result<Ca, String> {
    let mut tag = [0u8; 4];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut tag);
    let name = format!("Omnia local CA {}", hex::encode(tag));
    let key = KeyPair::generate().map_err(|e| format!("CA key not made: {e}"))?;
    let cert = ca_params(&name, now).self_signed(&key).map_err(|e| format!("local CA not made: {e}"))?;
    let pem = cert.pem();
    write_file(&dir.join(CA_KEY), key.serialize_pem().as_bytes(), true)?;
    write_file(&dir.join(CA_CERT), pem.as_bytes(), false)?;
    let parsed = parse(cert.der()).ok_or("local CA not readable")?;
    tracing::info!("HTTPS: local certificate authority created in {}", dir.display());
    Ok(Ca { key, cert, pem, subject_raw: parsed.subject_raw, not_after: parsed.not_after })
}

fn create_server(dir: &Path, ca: &Ca, wanted: &Wanted, now: OffsetDateTime) -> Result<(), String> {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, wanted.dns.first().map(String::as_str).unwrap_or("localhost"));
    params.distinguished_name = dn;
    let mut sans = Vec::new();
    for name in &wanted.dns {
        sans.push(SanType::DnsName(name.as_str().try_into().map_err(|e| format!("name {name}: {e}"))?));
    }
    sans.extend(wanted.ips.iter().map(|ip| SanType::IpAddress(*ip)));
    params.subject_alt_names = sans;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    params.not_before = now - BACKDATE;
    params.not_after = params.not_before + Duration::days(SERVER_DAYS);
    params.serial_number = Some(random_serial());
    let key = KeyPair::generate().map_err(|e| format!("server key not made: {e}"))?;
    let cert = params.signed_by(&key, &ca.cert, &ca.key).map_err(|e| format!("server certificate not made: {e}"))?;
    if parse(cert.der()).map(|p| p.issuer_raw) != Some(ca.subject_raw.clone()) {
        return Err("server certificate does not name the local CA".into());
    }
    write_file(&dir.join(SERVER_KEY), key.serialize_pem().as_bytes(), true)?;
    write_file(&dir.join(SERVER_CERT), cert.pem().as_bytes(), false)?;
    tracing::info!("HTTPS: server certificate made for {}", wanted.labels().join(", "));
    Ok(())
}

/// The stored server certificate still fits: same CA, not expiring soon, every wanted name in it.
fn server_still_good(dir: &Path, ca: &Ca, wanted: &Wanted, now: OffsetDateTime) -> bool {
    let Ok(bytes) = read_small(&dir.join(SERVER_CERT)) else { return false };
    let Some(der) = pem_blocks(&String::from_utf8_lossy(&bytes), "CERTIFICATE").into_iter().next() else { return false };
    let Some(p) = parse(&der) else { return false };
    p.issuer_raw == ca.subject_raw
        && p.not_after - now.unix_timestamp() >= RENEW_BEFORE_DAYS * 86_400
        && wanted.dns.iter().all(|d| p.dns.contains(d))
        && wanted.ips.iter().all(|ip| p.ips.contains(ip))
        && dir.join(SERVER_KEY).is_file()
}

/// The person's own certificate (`server.crt` + `server.key`), as it is.
fn load_user(dir: &Path) -> Result<Loaded, String> {
    let cert_pem = String::from_utf8(read_small(&dir.join(USER_CERT))?).map_err(|_| format!("{USER_CERT} is not PEM"))?;
    let chain: Vec<CertificateDer<'static>> = pem_blocks(&cert_pem, "CERTIFICATE").into_iter().map(CertificateDer::from).collect();
    let first = chain.first().ok_or_else(|| format!("{USER_CERT} holds no certificate"))?;
    let parsed = parse(first).ok_or_else(|| format!("{USER_CERT} is not readable"))?;
    let key = private_key(&read_key(&dir.join(USER_KEY))?).ok_or_else(|| format!("{USER_KEY} holds no private key"))?;
    let names = parsed.dns.iter().cloned().chain(parsed.ips.iter().map(IpAddr::to_string)).collect();
    let info = Info { source: Source::User, ca_pem: None, ca_sha256: None, ca_der_sha256: None, ca_not_after: None, cert_not_after: parsed.not_after, names };
    Ok(Loaded { chain, key, info })
}

/// The certificate to serve from `dir`: the person's own when present, else Omnia's (created or
/// renewed as needed).
pub fn load_or_create(dir: &Path, wanted: &Wanted) -> Result<Loaded, String> {
    load_or_create_at(dir, wanted, OffsetDateTime::now_utc())
}

pub fn load_or_create_at(dir: &Path, wanted: &Wanted, now: OffsetDateTime) -> Result<Loaded, String> {
    if dir.join(USER_CERT).is_file() && dir.join(USER_KEY).is_file() {
        return load_user(dir);
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("{} not created: {e}", dir.display()))?;
    key_protect::restrict_dir(dir)?;
    let ca = match load_ca(dir, now)? {
        Some(ca) => ca,
        None => create_ca(dir, now)?,
    };
    if !server_still_good(dir, &ca, wanted, now) {
        create_server(dir, &ca, wanted, now)?;
    }
    let cert_pem = String::from_utf8(read_small(&dir.join(SERVER_CERT))?).map_err(|_| format!("{SERVER_CERT} is not PEM"))?;
    let leaf = pem_blocks(&cert_pem, "CERTIFICATE").into_iter().next().ok_or_else(|| format!("{SERVER_CERT} holds no certificate"))?;
    let parsed = parse(&leaf).ok_or_else(|| format!("{SERVER_CERT} is not readable"))?;
    let key = private_key(&read_key(&dir.join(SERVER_KEY))?).ok_or_else(|| format!("{SERVER_KEY} holds no private key"))?;
    let ca_der = ca.cert.der().to_vec();
    let stored_ca_der = pem_blocks(&ca.pem, "CERTIFICATE").into_iter().next().unwrap_or(ca_der);
    let names = parsed.dns.iter().cloned().chain(parsed.ips.iter().map(IpAddr::to_string)).collect();
    let info = Info {
        source: Source::Omnia,
        ca_sha256: Some(sha256_hex(ca.pem.as_bytes())),
        ca_der_sha256: Some(sha256_hex(&stored_ca_der)),
        ca_pem: Some(ca.pem),
        ca_not_after: Some(ca.not_after),
        cert_not_after: parsed.not_after,
        names,
    };
    // the leaf only: clients that trust the CA build the chain themselves, and sending the root
    // is pointless (it would be ignored)
    Ok(Loaded { chain: vec![CertificateDer::from(leaf)], key, info })
}

/// `<project root>/data/tls`.
pub fn tls_dir(project_root: &Path) -> PathBuf {
    project_root.join(TLS_DIR)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("omnia-tls-{name}-{}-{}", std::process::id(), rand::random::<u32>()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn wanted(ips: &[&str]) -> Wanted {
        Wanted::new(vec!["omnia-test".into(), "localhost".into()], ips.iter().map(|ip| ip.parse().unwrap()).collect())
    }

    #[test]
    fn first_start_creates_ca_and_server_certificate_with_private_keys() {
        let dir = temp_dir("create");
        let loaded = load_or_create(&dir, &wanted(&["127.0.0.1", "::1", "192.0.2.10"])).unwrap();
        assert_eq!(loaded.info.source, Source::Omnia);
        for file in [CA_CERT, CA_KEY, SERVER_CERT, SERVER_KEY] {
            assert!(dir.join(file).is_file(), "{file}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for key in [CA_KEY, SERVER_KEY] {
                assert_eq!(std::fs::metadata(dir.join(key)).unwrap().permissions().mode() & 0o777, 0o600, "{key}");
            }
            assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        }
        let leaf = parse(&loaded.chain[0]).unwrap();
        let days = (leaf.not_after - OffsetDateTime::now_utc().unix_timestamp()) / 86_400;
        assert!((SERVER_DAYS - 2..=SERVER_DAYS).contains(&days), "server certificate valid {days} days");
        assert!(leaf.ips.contains(&"192.0.2.10".parse().unwrap()) && leaf.ips.contains(&"::1".parse().unwrap()));
        assert!(leaf.dns.contains(&"omnia-test".to_string()));
        let ca_days = (loaded.info.ca_not_after.unwrap() - OffsetDateTime::now_utc().unix_timestamp()) / 86_400;
        assert!(ca_days > 3600, "CA valid {ca_days} days");
        assert_eq!(loaded.info.ca_sha256.as_deref().unwrap(), sha256_hex(&std::fs::read(dir.join(CA_CERT)).unwrap()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_second_start_keeps_the_certificates_and_a_new_address_renews_only_the_server() {
        let dir = temp_dir("renew");
        load_or_create(&dir, &wanted(&["192.0.2.10"])).unwrap();
        let (ca, server) = (std::fs::read(dir.join(CA_CERT)).unwrap(), std::fs::read(dir.join(SERVER_CERT)).unwrap());
        load_or_create(&dir, &wanted(&["192.0.2.10"])).unwrap();
        assert_eq!(std::fs::read(dir.join(SERVER_CERT)).unwrap(), server, "nothing changed: nothing renewed");
        // an address that went away is no reason to renew
        load_or_create(&dir, &wanted(&[])).unwrap();
        assert_eq!(std::fs::read(dir.join(SERVER_CERT)).unwrap(), server);
        let loaded = load_or_create(&dir, &wanted(&["192.0.2.10", "198.51.100.7"])).unwrap();
        assert_ne!(std::fs::read(dir.join(SERVER_CERT)).unwrap(), server, "a new address: new server certificate");
        assert_eq!(std::fs::read(dir.join(CA_CERT)).unwrap(), ca, "the CA the clients installed stays");
        assert!(loaded.info.names.contains(&"198.51.100.7".to_string()));
        // the renewed certificate still chains to the stored CA
        let leaf = parse(&loaded.chain[0]).unwrap();
        let root = parse(&pem_blocks(&String::from_utf8(ca).unwrap(), "CERTIFICATE")[0]).unwrap();
        assert_eq!(leaf.issuer_raw, root.subject_raw);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_certificate_close_to_expiry_is_made_again() {
        let dir = temp_dir("expiry");
        let past = OffsetDateTime::now_utc() - Duration::days(SERVER_DAYS - RENEW_BEFORE_DAYS + 5);
        load_or_create_at(&dir, &wanted(&[]), past).unwrap();
        let old = std::fs::read(dir.join(SERVER_CERT)).unwrap();
        let loaded = load_or_create(&dir, &wanted(&[])).unwrap();
        assert_ne!(std::fs::read(dir.join(SERVER_CERT)).unwrap(), old);
        assert!(loaded.info.cert_not_after - OffsetDateTime::now_utc().unix_timestamp() > 300 * 86_400);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_persons_own_certificate_is_used_and_nothing_is_created() {
        let dir = temp_dir("user");
        std::fs::create_dir_all(&dir).unwrap();
        let mut params = CertificateParams::new(vec!["omnia.example".to_string()]).unwrap();
        params.not_after = OffsetDateTime::now_utc() + Duration::days(90);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        std::fs::write(dir.join(USER_CERT), cert.pem()).unwrap();
        std::fs::write(dir.join(USER_KEY), key.serialize_pem()).unwrap();
        let loaded = load_or_create(&dir, &wanted(&["192.0.2.10"])).unwrap();
        assert_eq!(loaded.info.source, Source::User);
        assert_eq!(loaded.info.names, ["omnia.example"]);
        assert!(loaded.info.ca_sha256.is_none());
        assert!(!dir.join(CA_CERT).exists() && !dir.join(SERVER_CERT).exists(), "nothing of Omnia's own was made");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extra_names_join_the_wanted_ones_once() {
        let wanted = Wanted::this_machine_and(" omnia.example.com, 203.0.113.9 ,[2001:db8::1], not a name, localhost");
        assert!(wanted.dns.contains(&"omnia.example.com".to_string()));
        assert_eq!(wanted.dns.iter().filter(|d| *d == "localhost").count(), 1);
        assert!(wanted.ips.contains(&"203.0.113.9".parse().unwrap()) && wanted.ips.contains(&"2001:db8::1".parse().unwrap()));
        assert!(!wanted.dns.iter().any(|d| d.contains(' ')));
    }

    #[test]
    fn link_local_and_loopback_addresses_are_not_put_in_the_certificate() {
        assert!(!reachable("169.254.1.2".parse().unwrap()) && !reachable("fe80::1".parse().unwrap()) && !reachable("127.0.0.2".parse().unwrap()));
        assert!(reachable("192.168.1.20".parse().unwrap()) && reachable("fd00::5".parse().unwrap()));
        assert!(is_dns_name("omnia-pc") && !is_dns_name("bad name") && !is_dns_name("-x"));
    }
}
