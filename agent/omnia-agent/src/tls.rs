// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! TLS for the agent's HTTP client. Two ways to trust a server that has no public certificate,
//! usable alone or together:
//! - a private CA (`server_ca_file`, PEM roots copied at enrolment): the chain and the server name
//!   (host of `server_url`, IP addresses included) are checked against exactly those roots, never
//!   the system or public ones. This survives leaf renewals (Caddy `tls internal` renews every 12 h);
//! - a pin (`server_cert_sha256`): only the server certificate with that SHA-256 is accepted (Omnia's
//!   self-signed certificate).
//!
//! With both, both checks must pass. With neither, the usual public CA check (webpki roots) applies.
//! The handshake signatures are checked in every case.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;

/// A CA file larger than this is refused (a few roots are a few KiB).
pub const MAX_CA_FILE_BYTES: u64 = 1024 * 1024;

/// How the agent trusts the server: the leaf pin and/or the private CA roots.
#[derive(Debug)]
struct ServerTrust {
    provider: Arc<rustls::crypto::CryptoProvider>,
    /// lower-case hex SHA-256 of the leaf certificate
    pin: Option<String>,
    /// chain + name check against the private roots only
    chain: Option<Arc<WebPkiServerVerifier>>,
}

impl ServerTrust {
    fn pin_matches(&self, der: &[u8]) -> bool {
        self.pin.as_deref().is_none_or(|pin| hex::encode(Sha256::digest(der)) == pin)
    }
}

impl ServerCertVerifier for ServerTrust {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Some(chain) = &self.chain {
            chain.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)?;
        }
        if self.pin_matches(end_entity.as_ref()) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure))
        }
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Reads a CA file and checks that it holds at least one valid PEM certificate: returns the file's
/// bytes (copied as is to `ca.pem` at enrolment) and the certificates.
pub fn read_ca_file(path: &Path) -> Result<(Vec<u8>, Vec<CertificateDer<'static>>), String> {
    let shown = path.display();
    let size = std::fs::metadata(path).map_err(|e| format!("CA file {shown} not readable: {e}"))?.len();
    if size > MAX_CA_FILE_BYTES {
        return Err(format!("CA file {shown} is larger than {} KiB: refused", MAX_CA_FILE_BYTES >> 10));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("CA file {shown} not readable: {e}"))?;
    let certs = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("CA file {shown} is not valid PEM: {e}"))?;
    if certs.is_empty() {
        return Err(format!("CA file {shown} contains no PEM certificate (-----BEGIN CERTIFICATE-----)"));
    }
    Ok((bytes, certs))
}

/// The certificates of a CA file (see [`read_ca_file`]).
pub fn load_ca_file(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    read_ca_file(path).map(|(_, certs)| certs)
}

/// The root store built from exactly `certs` (no system roots).
fn private_roots(certs: &[CertificateDer<'static>]) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots.add(cert.clone()).map_err(|e| format!("CA certificate not usable as a root: {e}"))?;
    }
    Ok(roots)
}

/// A ureq agent builder: no redirects, the given timeout, and the custom verifier when `pin`
/// (normalised lower-case hex) and/or `ca` (private CA roots, from [`load_ca_file`]) is set.
pub fn agent_builder(timeout: std::time::Duration, pin: Option<&str>, ca: Option<&[CertificateDer<'static>]>) -> Result<ureq::AgentBuilder, String> {
    // No pooled connections: the server closes keep-alive connections idle for 20 s (anti-Slowloris),
    // and ureq does not retry a POST on a reused connection the server already closed, so one stale
    // socket stalled the whole queue. The agent sends a few requests a minute; a new connection each is cheap.
    let builder = ureq::AgentBuilder::new()
        .timeout(timeout)
        .redirects(0)
        .max_idle_connections(0)
        .max_idle_connections_per_host(0)
        .user_agent(&format!("omnia-agent/{}", crate::AGENT_VERSION));
    if pin.is_none() && ca.is_none() {
        return Ok(builder);
    }
    Ok(builder.tls_config(Arc::new(client_config(pin, ca)?)))
}

fn client_config(pin: Option<&str>, ca: Option<&[CertificateDer<'static>]>) -> Result<rustls::ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let chain = match ca {
        Some(certs) => Some(
            WebPkiServerVerifier::builder_with_provider(Arc::new(private_roots(certs)?), provider.clone())
                .build()
                .map_err(|e| format!("TLS setup failed: {e}"))?,
        ),
        None => None,
    };
    let verifier = Arc::new(ServerTrust { provider: provider.clone(), pin: pin.map(str::to_string), chain });
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS setup failed: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

/// true when a request failed because the server certificate was refused (chain, name or pin):
/// typically another program (antivirus HTTPS scanning, proxy) intercepting the connection and
/// presenting its own certificate. ureq keeps the rustls error inside an `io::Error`.
pub fn is_certificate_refused(error: &ureq::Error) -> bool {
    fn invalid_certificate(e: &(dyn std::error::Error + 'static)) -> bool {
        matches!(e.downcast_ref::<rustls::Error>(), Some(rustls::Error::InvalidCertificate(_)))
    }
    let ureq::Error::Transport(transport) = error else { return false };
    let mut next = std::error::Error::source(transport);
    while let Some(e) = next {
        let inner = e.downcast_ref::<std::io::Error>().and_then(std::io::Error::get_ref);
        if invalid_certificate(e) || inner.is_some_and(|i| invalid_certificate(i)) {
            return true;
        }
        next = e.source();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_pinned_certificate_is_accepted() {
        let der = b"not a real certificate, only its bytes are hashed";
        let pin = hex::encode(Sha256::digest(der));
        let verifier = ServerTrust { provider: Arc::new(rustls::crypto::ring::default_provider()), pin: Some(pin), chain: None };
        let name = rustls::pki_types::ServerName::try_from("omnia.lan").unwrap();
        let now = rustls::pki_types::UnixTime::now();
        let good = rustls::pki_types::CertificateDer::from(der.to_vec());
        assert!(verifier.verify_server_cert(&good, &[], &name, &[], now).is_ok());
        let other = rustls::pki_types::CertificateDer::from(b"another certificate".to_vec());
        assert!(verifier.verify_server_cert(&other, &[], &name, &[], now).is_err());
    }
}
