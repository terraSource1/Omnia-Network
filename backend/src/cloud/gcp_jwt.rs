// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Google service-account JWT (RS256, signed with `ring`) for the OAuth2 JWT-bearer grant.
//! The private key comes from the sealed `service_account_json` credential; it is only parsed here and
//! never logged. The `token_uri` of the JSON is ignored: the token always comes from Google's fixed endpoint.

use crate::cloud::model::CollectError;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use serde_json::{json, Value};

/// The only token endpoint (the JWT audience).
pub(super) const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
/// Scope of the token. Cloud SQL Admin accepts only the full `cloud-platform` scope; what the token can do
/// is limited by the service account's roles (Viewer, Security Reviewer), and Omnia only sends GETs.
pub(super) const SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
const LIFETIME_SECS: i64 = 3600;
const MAX_JSON_BYTES: usize = 16 * 1024;

/// The parts of a service-account key Omnia uses.
pub(super) struct ServiceAccount {
    pub client_email: String,
    pub project_id: String,
    key_id: String,
    key: RsaKeyPair,
}

/// Parses the service-account JSON the Admin pasted. Any problem is `InvalidInput` (never echoed).
pub(super) fn parse_service_account(raw: &str) -> Result<ServiceAccount, CollectError> {
    if raw.len() > MAX_JSON_BYTES {
        return Err(CollectError::InvalidInput);
    }
    let value: Value = serde_json::from_str(raw).map_err(|_| CollectError::InvalidInput)?;
    let text = |key: &str| value.get(key).and_then(Value::as_str).unwrap_or_default().to_string();
    if text("type") != "service_account" {
        return Err(CollectError::InvalidInput);
    }
    let client_email = text("client_email");
    if client_email.is_empty() || client_email.len() > 256 || !client_email.contains('@') {
        return Err(CollectError::InvalidInput);
    }
    let der = pem_pkcs8(&text("private_key")).ok_or(CollectError::InvalidInput)?;
    let key = RsaKeyPair::from_pkcs8(&der).map_err(|_| CollectError::InvalidInput)?;
    Ok(ServiceAccount { client_email, project_id: text("project_id"), key_id: text("private_key_id"), key })
}

/// The DER bytes of a `-----BEGIN PRIVATE KEY-----` (PKCS#8) PEM block.
fn pem_pkcs8(pem: &str) -> Option<Vec<u8>> {
    let body = pem.trim().strip_prefix("-----BEGIN PRIVATE KEY-----")?;
    let body = body.split("-----END PRIVATE KEY-----").next()?;
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD.decode(compact).ok()
}

/// The signed JWT assertion for the token request, issued at `now` (Unix seconds).
pub(super) fn assertion(account: &ServiceAccount, now: i64) -> Result<String, CollectError> {
    let mut header = json!({"alg": "RS256", "typ": "JWT"});
    if !account.key_id.is_empty() {
        header["kid"] = Value::String(account.key_id.clone());
    }
    let claims = json!({
        "iss": account.client_email,
        "scope": SCOPE,
        "aud": TOKEN_URL,
        "iat": now,
        "exp": now + LIFETIME_SECS,
    });
    let signing_input = format!("{}.{}", URL_SAFE_NO_PAD.encode(header.to_string()), URL_SAFE_NO_PAD.encode(claims.to_string()));
    let mut signature = vec![0u8; account.key.public().modulus_len()];
    account
        .key
        .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), signing_input.as_bytes(), &mut signature)
        .map_err(|_| CollectError::InvalidInput)?;
    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};

    const ACCOUNT: &str = include_str!("../../tests/fixtures/cloud/gcp/test_service_account.json");
    const PUBLIC_KEY: &[u8] = include_bytes!("../../tests/fixtures/cloud/gcp/test_key_public.der");

    #[test]
    fn assertion_verifies_against_the_test_key() {
        let account = parse_service_account(ACCOUNT).unwrap();
        let jwt = assertion(&account, 1_700_000_000).unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let signature = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        let signed = format!("{}.{}", parts[0], parts[1]);
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, PUBLIC_KEY).verify(signed.as_bytes(), &signature).unwrap();
        let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["alg"], "RS256");
        assert_eq!(header["kid"], "0000test0000key0000id");
        let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["iss"], "omnia-reader@omnia-test-project.iam.gserviceaccount.com");
        assert_eq!(claims["aud"], TOKEN_URL, "the token_uri of the JSON is ignored");
        assert_eq!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(), LIFETIME_SECS);
        // a tampered payload does not verify
        let tampered = format!("{}.{}", parts[0], URL_SAFE_NO_PAD.encode(b"{\"iss\":\"x\"}"));
        assert!(UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, PUBLIC_KEY).verify(tampered.as_bytes(), &signature).is_err());
    }

    #[test]
    fn bad_service_accounts_are_invalid_input() {
        for raw in ["", "{}", "not json", r#"{"type":"authorized_user"}"#, r#"{"type":"service_account","client_email":"a@b","private_key":"x"}"#] {
            assert_eq!(parse_service_account(raw).err(), Some(CollectError::InvalidInput), "{raw}");
        }
        assert_eq!(parse_service_account(&"x".repeat(MAX_JSON_BYTES + 1)).err(), Some(CollectError::InvalidInput));
    }
}
