// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part A: the update check job (once a day by default, off with `check_enabled = 0` or
//! `OMNIA_UPDATES=off`, never under the test env) and `check_now`. It reads the releases list,
//! picks the newest release of the chosen channel, downloads and verifies its manifest
//! (`signing::verify`, then `Manifest::parse`), stores the verified manifest in `update_settings`
//! (`latest_json`) and, for a newer rules release, hands over to `rules_bundle` when `rules_auto`.
//!
//! Nothing about the installation is sent: one GET of the public releases list, then the two small
//! manifest files of a newer release. The schema is created only when a check has run.

use super::apply::{self, Activity};
use super::http::{Client, MAX_SMALL_ANSWER_BYTES};
use super::manifest::{self, compare_versions, Manifest, MANIFEST_FILE, MAX_MANIFEST_BYTES, SIGNATURE_SUFFIX, VERSION};
use super::releases::{self, Release};
pub use super::signing::{use_test_public_key, verify_release_signature};
use super::signing::MAX_SIGNATURE_BYTES;
use super::{db, UpdateError};
use crate::context::AppContext;
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use serde_json::Value;
use sqlx::SqlitePool;
use std::cmp::Ordering;
use std::sync::Mutex;
use std::time::Duration;

/// Environment switch: `OMNIA_UPDATES=off` stops the periodic check.
pub const ENV: &str = "OMNIA_UPDATES";
const FIRST_CHECK_AFTER: Duration = Duration::from_secs(10 * 60);
const CHECK_EVERY: Duration = Duration::from_secs(24 * 3600);

// `update_settings` keys of this part
pub const KEY_CHECK_ENABLED: &str = "check_enabled";
pub const KEY_CHANNEL: &str = "channel";
pub const KEY_RULES_AUTO: &str = "rules_auto";
pub const KEY_LAST_CHECK_AT: &str = "last_check_at";
pub const KEY_LAST_CHECK_CODE: &str = "last_check_code";
/// The last verified manifest newer than the running version ('' when there is none).
pub const KEY_LATEST_JSON: &str = "latest_json";
/// Download URL of that release's package for this platform (from the releases list; the
/// package itself is only trusted through the SHA-256 of the signed manifest).
pub const KEY_LATEST_PACKAGE_URL: &str = "latest_package_url";
/// The security release already announced (one notification per version).
pub const KEY_SECURITY_NOTIFIED: &str = "security_notified";

static TEST_BASE: Mutex<Option<String>> = Mutex::new(None);

/// Points every update call of this process at a loopback mock (integration tests only; there is no
/// route, setting or environment variable for it, and it is ignored outside the test environment).
#[doc(hidden)]
pub fn use_loopback_mock(base: &str) {
    drop(Client::for_tests(base)); // panics unless the base is loopback
    *TEST_BASE.lock().unwrap_or_else(|e| e.into_inner()) = Some(base.to_string());
}

/// The HTTP client of the routes and the job.
pub fn client() -> Client {
    let base = TEST_BASE.lock().unwrap_or_else(|e| e.into_inner()).clone();
    match base {
        Some(base) if crate::threats::is_test_env() => Client::for_tests(&base),
        _ => Client::new(),
    }
}

/// The Admin's choices (defaults: stable channel, check on, rules on).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateSettings {
    pub channel: String,
    pub check_enabled: bool,
    pub rules_auto: bool,
}

fn flag(value: Option<String>) -> bool {
    value.is_none_or(|v| v != "0")
}

pub async fn settings(pool: &SqlitePool) -> Result<UpdateSettings, sqlx::Error> {
    let channel = db::get_setting(pool, KEY_CHANNEL).await?.filter(|c| manifest::CHANNELS.contains(&c.as_str())).unwrap_or_else(|| "stable".into());
    Ok(UpdateSettings {
        channel,
        check_enabled: flag(db::get_setting(pool, KEY_CHECK_ENABLED).await?),
        rules_auto: flag(db::get_setting(pool, KEY_RULES_AUTO).await?),
    })
}

/// The stored verified manifest, when it is still newer than the running version.
pub async fn latest(pool: &SqlitePool) -> Option<Manifest> {
    let text = db::get_setting(pool, KEY_LATEST_JSON).await.ok()??;
    let manifest: Manifest = serde_json::from_str(&text).ok()?;
    (compare_versions(&manifest.version, VERSION) == Ordering::Greater).then_some(manifest)
}

/// Forgets the known newer version (nothing newer, or the channel changed).
pub async fn forget_latest(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    db::set_setting(pool, KEY_LATEST_JSON, "").await?;
    db::set_setting(pool, KEY_LATEST_PACKAGE_URL, "").await
}

/// Downloads a release's manifest and signature and verifies the signature BEFORE anything of
/// the manifest is parsed.
pub async fn fetch_verified_manifest(client: &Client, release: &Release) -> Result<Manifest, UpdateError> {
    let version = release.app_version().ok_or(UpdateError::BadManifest)?;
    let manifest_asset = release.asset(MANIFEST_FILE).ok_or(UpdateError::NotFound)?;
    let signature_asset = release.asset(&format!("{MANIFEST_FILE}{SIGNATURE_SUFFIX}")).ok_or(UpdateError::NotFound)?;
    let bytes = client.get_small(&manifest_asset.url, "application/octet-stream", MAX_MANIFEST_BYTES).await?.body;
    let signature = client.get_small(&signature_asset.url, "application/octet-stream", MAX_SIGNATURE_BYTES).await?.body;
    let signature = std::str::from_utf8(&signature).map_err(|_| UpdateError::BadSignature)?;
    if !verify_release_signature(&bytes, signature) {
        return Err(UpdateError::BadSignature);
    }
    Manifest::parse(&bytes, version).map_err(|_| UpdateError::BadManifest)
}

/// Runs one check now (the route and the job). `Busy` while a check, download or install runs.
/// The outcome is stored as `last_check_at` / `last_check_code` (`ok` or an error code).
pub async fn check_now(ctx: &AppContext) -> Result<(), UpdateError> {
    if !any_group_allowed() {
        return Err(UpdateError::Network);
    }
    let Some(_guard) = apply::try_begin(Activity::Checking) else { return Err(UpdateError::Busy) };
    let client = client();
    let result = check_with(ctx, &client).await;
    let code = match result {
        Ok(()) => "ok",
        Err(e) => e.code(),
    };
    let stored = async {
        db::set_setting(&ctx.pool, KEY_LAST_CHECK_AT, &crate::util_time::now_iso()).await?;
        db::set_setting(&ctx.pool, KEY_LAST_CHECK_CODE, code).await
    };
    if let Err(e) = stored.await {
        tracing::warn!("Update check: result not stored: {e}");
    }
    result
}

/// The release list is read for the update check and for the rules: either group may do it.
fn any_group_allowed() -> bool {
    use crate::egress::{allowed, Group};
    allowed(Group::UpdateCheck) || allowed(Group::RulesAuto)
}

async fn check_with(ctx: &AppContext, client: &Client) -> Result<(), UpdateError> {
    let list = client.get_small(&releases::list_url(&releases::repo()), "application/vnd.github+json", MAX_SMALL_ANSWER_BYTES).await?;
    let list = releases::parse_list(&list.body).ok_or(UpdateError::BadAnswer)?;
    let settings = settings(&ctx.pool).await.map_err(|_| UpdateError::BadAnswer)?;
    let app = if crate::egress::allowed(crate::egress::Group::UpdateCheck) { check_app(ctx, client, &list, &settings.channel).await } else { Ok(()) };
    if settings.rules_auto && crate::egress::allowed(crate::egress::Group::RulesAuto) {
        check_rules(ctx, client, &list).await;
    }
    app
}

async fn check_app(ctx: &AppContext, client: &Client, list: &[Release], channel: &str) -> Result<(), UpdateError> {
    let newer = releases::latest_app(list, channel).filter(|r| r.app_version().is_some_and(|v| compare_versions(v, VERSION) == Ordering::Greater));
    let Some(release) = newer else {
        forget_latest(&ctx.pool).await.map_err(|_| UpdateError::BadAnswer)?;
        return Ok(());
    };
    let manifest = fetch_verified_manifest(client, release).await?;
    // the GitHub pre-release flag is not signed: the signed channel decides
    if channel == "stable" && manifest.channel != "stable" {
        return Err(UpdateError::BadManifest);
    }
    let package_url = manifest.asset_for(manifest::PLATFORM).and_then(|a| release.asset(&a.file)).map(|a| a.url.clone()).unwrap_or_default();
    let text = serde_json::to_string(&manifest).map_err(|_| UpdateError::BadManifest)?;
    let stored = async {
        db::set_setting(&ctx.pool, KEY_LATEST_JSON, &text).await?;
        db::set_setting(&ctx.pool, KEY_LATEST_PACKAGE_URL, &package_url).await
    };
    stored.await.map_err(|_| UpdateError::BadAnswer)?;
    if manifest.security {
        notify_security_release(ctx, &manifest.version).await;
    }
    Ok(())
}

/// One notification per security release, through the threat centre (in-app list and the
/// configured alert channels).
async fn notify_security_release(ctx: &AppContext, version: &str) {
    if db::get_setting(&ctx.pool, KEY_SECURITY_NOTIFIED).await.ok().flatten().as_deref() == Some(version) {
        return;
    }
    let threat = NewThreat {
        threat_type: "OMNIA_SECURITY_UPDATE".into(),
        details: format!("Omnia {version} is a security update: install it from Settings, Updates."),
        details_msg: Some(Msg::new("updates.notice.security_release").with("version", version)),
        severity: "HIGH".into(),
        hostname: Some("Omnia".into()),
        scan_finding: true,
        ..Default::default()
    };
    match ctx.threats.record_threat(threat).await {
        Ok(_) => {
            if let Err(e) = db::set_setting(&ctx.pool, KEY_SECURITY_NOTIFIED, version).await {
                tracing::warn!("Update check: security notice not stored: {e}");
            }
        }
        Err(e) => tracing::warn!("Update check: security notice not recorded: {e}"),
    }
}

/// A newer rules release is handed to the rules bundle installer (its outcome is its history row).
async fn check_rules(ctx: &AppContext, client: &Client, list: &[Release]) {
    let Some(release) = releases::latest_rules(list) else { return };
    let Some(version) = release.rules_version() else { return };
    let status = rules_status(ctx).await;
    let installed = status.get("version").and_then(Value::as_str);
    if installed.is_some_and(|v| compare_versions(version, v) != Ordering::Greater) {
        return;
    }
    match install_rules(ctx, client, release).await {
        // not newer than the installed bundle, or an install already runs
        Ok(()) | Err(UpdateError::NoUpdate) | Err(UpdateError::Busy) => {}
        Err(e) => tracing::warn!("Update check: rules {version} not installed: {}", e.code()),
    }
}

/// `{"version","installed_at","source":"bundle|builtin","verified"}` of the rules the engine uses.
pub(crate) async fn rules_status(ctx: &AppContext) -> Value {
    super::rules_bundle::rules_status(ctx).await
}

async fn install_rules(ctx: &AppContext, client: &Client, release: &Release) -> Result<(), UpdateError> {
    super::rules_bundle::install_from_release(ctx, client, release).await.map(|_| ())
}

/// Whether the periodic job may run in this process.
pub fn job_enabled() -> bool {
    !crate::threats::is_test_env() && crate::util_parse::switch_env(ENV, true)
}

async fn tick(ctx: &AppContext) {
    if !any_group_allowed() {
        return;
    }
    match settings(&ctx.pool).await {
        Ok(s) if !s.check_enabled => return,
        Ok(_) => {}
        Err(e) => {
            tracing::warn!("Update check: settings not read: {e}");
            return;
        }
    }
    match check_now(ctx).await {
        Ok(()) | Err(UpdateError::Busy) => {}
        Err(e) => tracing::info!("Update check failed: {}", e.code()),
    }
}

/// Starts the periodic check (server start): 10 minutes after start, then every 24 hours.
pub fn spawn(ctx: AppContext) {
    if !job_enabled() {
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_CHECK_AFTER).await;
        loop {
            tick(&ctx).await;
            tokio::time::sleep(CHECK_EVERY).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_default_on() {
        assert!(flag(None));
        assert!(flag(Some("1".into())));
        assert!(!flag(Some("0".into())));
    }
}
