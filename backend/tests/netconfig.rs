// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Network configuration backup (session 4e, part B) against a fake `ssh` (`OMNIA_TEST_NETCONFIG_SSH`,
//! read by debug builds only): a shell script that logs its arguments and environment, writes the
//! "served" host key when asked to scan (`accept-new`), checks the pinned key like
//! `StrictHostKeyChecking=yes`, plays ssh's password helper (announcement on standard error, the
//! password read from standard input) and prints fixture configurations. No real network.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use base64::Engine;
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use omnia_backend_rust::host_inventory::ssh::fingerprint;
use omnia_backend_rust::netconfig::job::{backup_device, Outcome};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use tower::ServiceExt;

const PASSWORD: &str = "pw ok 1";

const FAKE_SSH: &str = r##"#!/bin/sh
DIR='@DIR@'
kh=''; alias=''; host=''; cmd=''; after=0; password_auth=0; strict=''
for a in "$@"; do
  if [ "$after" = 1 ]; then
    if [ -z "$host" ]; then host="$a"; else cmd="$a"; fi
    continue
  fi
  case "$a" in
    --) after=1 ;;
    UserKnownHostsFile=*) kh=$(printf '%s' "${a#UserKnownHostsFile=}" | tr -d '"') ;;
    HostKeyAlias=*) alias="${a#HostKeyAlias=}" ;;
    StrictHostKeyChecking=*) strict="${a#StrictHostKeyChecking=}" ;;
    PubkeyAuthentication=no) password_auth=1 ;;
  esac
done
printf '%s|%s|%s\n' "$host" "$cmd" "$*" >> "$DIR/calls.log"
env >> "$DIR/env.log"
served=$(cat "$DIR/served/$host" 2>/dev/null || cat "$DIR/served/default")
if [ "$strict" = accept-new ]; then
  printf '%s ssh-ed25519 %s\n' "$alias" "$served" > "$kh"
  echo "omnia@$host: Permission denied (publickey)." >&2; exit 255
fi
if [ "$host" = 192.0.2.66 ]; then
  echo "ssh: connect to host 192.0.2.66 port 22: Connection timed out" >&2; exit 255
fi
if ! grep -qxF "$alias ssh-ed25519 $served" "$kh" 2>/dev/null; then
  if grep -q "^$alias " "$kh" 2>/dev/null; then
    echo "@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@" >&2
  else
    echo "No ED25519 host key is known for $alias and you have requested strict checking." >&2
  fi
  echo "Host key verification failed." >&2; exit 255
fi
if [ "$password_auth" = 1 ]; then
  printf 'omnia-netconfig-askpass %s\n' "$OMNIA_NETCONFIG_ASKPASS" >&2
  IFS= read -r pw
  if [ "$pw" != 'pw ok 1' ]; then
    echo "omnia@$host: Permission denied (password)." >&2; exit 255
  fi
fi
case "$cmd" in
  "show running-config view full")
    if [ -e "$DIR/noviewfull/$host" ]; then printf '                          ^\n%% Invalid input detected at '"'"'^'"'"' marker.\n'; exit 0; fi
    cat "$DIR/config/$host" ;;
  "show running-config"|"/export terse") cat "$DIR/config/$host" ;;
  "")
    IFS= read -r first; IFS= read -r second
    printf '%s|%s\n' "$first" "$second" >> "$DIR/script.log"
    printf 'Type help or '"'"'?'"'"' for a list of available commands.\r\nfw1# terminal pager 0\r\nfw1# show running-config\r\n'
    cat "$DIR/config/$host"
    printf 'fw1# '
    sleep 3 ;;
  *) echo "unexpected: $cmd" >&2; exit 127 ;;
esac
exit 0
"##;

fn ed25519_b64(fill: u8) -> String {
    let mut blob = vec![0, 0, 0, 11];
    blob.extend_from_slice(b"ssh-ed25519");
    blob.extend_from_slice(&[0, 0, 0, 32]);
    blob.extend_from_slice(&[fill; 32]);
    base64::engine::general_purpose::STANDARD.encode(blob)
}

fn sha256_of(b64: &str) -> String {
    fingerprint(&base64::engine::general_purpose::STANDARD.decode(b64).unwrap())
}

/// Every log line of this test binary.
fn logs() -> &'static Arc<Mutex<Vec<u8>>> {
    static LOGS: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    LOGS.get_or_init(|| Arc::new(Mutex::new(Vec::new())))
}

struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn fakes() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let _ = tracing_subscriber::fmt().with_max_level(tracing::Level::TRACE).with_writer(|| Capture(logs().clone())).try_init();
        let dir = std::env::temp_dir().join(format!("omnia-fake-netconfig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["served", "config", "noviewfull"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        std::fs::write(dir.join("served/default"), ed25519_b64(1)).unwrap();
        for log in ["calls.log", "env.log", "script.log"] {
            std::fs::write(dir.join(log), "").unwrap();
        }
        let path = dir.join("ssh");
        std::fs::write(&path, FAKE_SSH.replace("@DIR@", &dir.to_string_lossy())).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::env::set_var("OMNIA_TEST_NETCONFIG_SSH", &path);
        std::env::set_var("OMNIA_TESTING", "1");
        dir
    })
}

fn serve_config(host: &str, text: &str) {
    std::fs::write(fakes().join("config").join(host), text).unwrap();
}

fn calls(host: &str) -> Vec<(String, String)> {
    std::fs::read_to_string(fakes().join("calls.log"))
        .unwrap()
        .lines()
        .filter_map(|line| {
            let mut f = line.splitn(3, '|');
            let (h, cmd, args) = (f.next()?, f.next()?, f.next()?);
            (h == host).then(|| (cmd.to_string(), args.to_string()))
        })
        .collect()
}

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> Response {
    let mut request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    let body = match body {
        Some(json) => {
            request = request.header("content-type", "application/json");
            Body::from(json.to_string())
        }
        None => Body::empty(),
    };
    app.from(LAN_CLIENT).oneshot(request.body(body).unwrap()).await.unwrap()
}

async fn ok_json(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> Value {
    let response = send(app, token, method, uri, body).await;
    let status = response.status();
    let value = json_body(response).await;
    assert_eq!(status, StatusCode::OK, "{method} {uri}: {value}");
    value
}

/// Adds a device, scans and accepts its key; returns its id.
async fn ready_device(app: &TestApp, admin: &str, body: Value) -> i64 {
    let device = ok_json(app, admin, "POST", "/api/netconfig/devices", Some(body)).await;
    let id = device["id"].as_i64().unwrap();
    let scanned = ok_json(app, admin, "POST", &format!("/api/netconfig/devices/{id}/hostkey/scan"), None).await;
    ok_json(app, admin, "POST", &format!("/api/netconfig/devices/{id}/hostkey/accept"), Some(json!({ "fingerprint_sha256": scanned["fingerprint_sha256"] }))).await;
    id
}

async fn threats(app: &TestApp, kind: &str) -> Vec<(String, String)> {
    sqlx::query_as("SELECT details, source_ip FROM Network_Threats WHERE threat_type = ? ORDER BY id").bind(kind).fetch_all(&app.pool).await.unwrap()
}

async fn audit_count(app: &TestApp, event: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM security_audit_chain WHERE event = ?").bind(event).fetch_one(&app.pool).await.unwrap_or(0)
}

const IOS_V1: &str = "Building configuration...\n\nCurrent configuration : 1234 bytes\n!\n! Last configuration change at 10:00:00 UTC Mon Nov 17 2026 by admin\n! NVRAM config last updated at 10:01:00 UTC Mon Nov 17 2026 by admin\n!\nversion 15.2\nhostname core-sw\nenable secret 9 $9$oldsecretvalue\nusername admin privilege 15 secret 9 $9$adminhash\nsnmp-server community s3cr3tcomm RO\nntp clock-period 17179869\ninterface Gi0/1\n description uplink\n shutdown\n!\nend\n";

#[tokio::test]
async fn backups_are_redacted_versioned_on_change_and_alerted() {
    let dir = fakes();
    let app = TestApp::new("netconfig-flow").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;

    let device = ok_json(&app, &admin, "POST", "/api/netconfig/devices", Some(json!({ "name": "core <sw>", "address": "192.0.2.20", "username": "omnia", "profile": "cisco_ios" }))).await;
    let id = device["id"].as_i64().unwrap();
    for (field, value) in [
        ("auth", json!("key")),
        ("has_secret", json!(false)),
        ("port", json!(22)),
        ("profile", json!("cisco_ios")),
        ("legacy_algorithms", json!(false)),
        ("enabled", json!(true)),
        ("host_key_accepted", json!(false)),
        ("last_status", Value::Null),
        ("versions_count", json!(0)),
        ("last_change_at", Value::Null),
        ("asset_id", Value::Null),
    ] {
        assert_eq!(device[field], value, "{field}: {device}");
    }
    // nothing runs before an Admin accepted the host key
    let early = send(&app, &admin, "POST", &format!("/api/netconfig/devices/{id}/backup-now"), None).await;
    assert_eq!(early.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(early).await["detail"], "host_key_not_accepted");
    assert!(calls("192.0.2.20").is_empty());

    // the scan reads the key into a throwaway file, never Omnia's known_hosts
    let scanned = ok_json(&app, &admin, "POST", &format!("/api/netconfig/devices/{id}/hostkey/scan"), None).await;
    assert_eq!(scanned["fingerprint_sha256"], sha256_of(&ed25519_b64(1)));
    assert_eq!(scanned["key_type"], "ssh-ed25519");
    let scan_args = &calls("192.0.2.20")[0].1;
    assert!(scan_args.contains("StrictHostKeyChecking=accept-new") && scan_args.contains("IdentityFile=none") && scan_args.contains(" -N "), "{scan_args}");
    assert!(!scan_args.contains("data/netconfig/known_hosts\""), "{scan_args}");
    let known_hosts = app.root.join("data/netconfig/known_hosts");
    assert!(!std::fs::read_to_string(&known_hosts).unwrap_or_default().contains(&format!("omnia-netcfg-{id} ")));
    let leftovers: Vec<_> = std::fs::read_dir(app.root.join("data/netconfig")).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with("scan-")).collect();
    assert!(leftovers.is_empty(), "the throwaway file is removed");

    let wrong = send(&app, &admin, "POST", &format!("/api/netconfig/devices/{id}/hostkey/accept"), Some(json!({ "fingerprint_sha256": sha256_of(&ed25519_b64(2)) }))).await;
    assert_eq!(wrong.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(wrong).await["detail"], "fingerprint_mismatch");
    let accepted = ok_json(&app, &admin, "POST", &format!("/api/netconfig/devices/{id}/hostkey/accept"), Some(json!({ "fingerprint_sha256": scanned["fingerprint_sha256"] }))).await;
    assert_eq!(accepted["host_key_accepted"], true);
    assert_eq!(std::fs::read_to_string(&known_hosts).unwrap(), format!("omnia-netcfg-{id} ssh-ed25519 {}\n", ed25519_b64(1)));

    // first backup: the fixed command, secrets redacted, noise not stored, who/when kept
    serve_config("192.0.2.20", IOS_V1);
    let first = ok_json(&app, &admin, "POST", &format!("/api/netconfig/devices/{id}/backup-now"), None).await;
    assert_eq!((first["last_status"].as_str(), first["last_error"].clone(), first["versions_count"].as_i64()), (Some("ok"), Value::Null, Some(1)), "{first}");
    assert_eq!(first["running"], false);
    let made = calls("192.0.2.20");
    let (command, args) = made.last().unwrap();
    assert_eq!(command, "show running-config view full");
    for option in ["-T", "-n", "-o StrictHostKeyChecking=yes", "-o BatchMode=yes", &format!("-o HostKeyAlias=omnia-netcfg-{id}")] {
        assert!(args.contains(option), "{option}: {args}");
    }
    assert!(args.contains(&format!("UserKnownHostsFile=\"{}\"", known_hosts.display())) && args.contains(&format!("-i {}", app.root.join("data/keys/omnia_ssh_ed25519").display())));
    let versions = ok_json(&app, &admin, "GET", &format!("/api/netconfig/devices/{id}/versions"), None).await;
    let v1 = versions[0]["id"].as_i64().unwrap();
    let content = ok_json(&app, &admin, "GET", &format!("/api/netconfig/versions/{v1}"), None).await;
    assert_eq!((content["id"].as_i64(), content["device_id"].as_i64()), (Some(v1), Some(id)));
    let text = content["content"].as_str().unwrap();
    for secret in ["$9$oldsecretvalue", "$9$adminhash", "s3cr3tcomm"] {
        assert!(!text.contains(secret), "{secret} stored:\n{text}");
    }
    assert!(text.contains("enable secret <redacted:") && text.contains("snmp-server community <redacted:"), "{text}");
    assert!(!text.contains("Building configuration") && !text.contains("Current configuration") && !text.contains("clock-period"), "{text}");
    assert!(text.contains("! Last configuration change at 10:00:00 UTC Mon Nov 17 2026 by admin"));
    assert_eq!(versions[0]["size"].as_u64(), Some(text.len() as u64));
    assert!(threats(&app, "NETCONFIG_CHANGED").await.is_empty(), "the first version is no change");

    // only volatile lines differ: no new version, no alert
    serve_config(
        "192.0.2.20",
        &IOS_V1
            .replace("1234 bytes", "1240 bytes")
            .replace("10:00:00 UTC Mon Nov 17 2026 by admin", "11:00:00 UTC Tue Nov 18 2026 by bob")
            .replace("17179869", "17179870"),
    );
    assert_eq!(backup_device(&app.ctx, id).await.unwrap(), Some(Outcome::Unchanged));
    assert_eq!(ok_json(&app, &admin, "GET", &format!("/api/netconfig/devices/{id}/versions"), None).await.as_array().unwrap().len(), 1);

    // a real change (a line and a secret): new version, alert, audit
    let v2_text = IOS_V1.replace(" shutdown\n", " no shutdown\n").replace("$9$oldsecretvalue", "$9$newsecretvalue").replace("by admin", "by bob");
    serve_config("192.0.2.20", &v2_text);
    let Some(Outcome::Changed { version: v2, added, removed }) = backup_device(&app.ctx, id).await.unwrap() else { panic!("expected a change") };
    assert_eq!((added, removed), (4, 4), "the line, the secret's tag and the two who/when stamps");
    let alerted = threats(&app, "NETCONFIG_CHANGED").await;
    assert_eq!(alerted.len(), 1);
    assert_eq!(alerted[0].1, "192.0.2.20");
    assert!(alerted[0].0.contains("core <sw>") && alerted[0].0.contains("+4 -4"), "{alerted:?}");
    assert!(!alerted[0].0.contains("shutdown"), "no configuration text in alerts");
    assert_eq!(audit_count(&app, "netconfig_changed").await, 1);

    let listed = ok_json(&app, &admin, "GET", &format!("/api/netconfig/devices/{id}/versions"), None).await;
    let listed = listed.as_array().unwrap();
    assert_eq!((listed[0]["id"].as_i64(), listed[1]["id"].as_i64()), (Some(v2), Some(v1)), "newest first");
    assert!(v2 > v1);
    assert_eq!((listed[0]["lines_added"].as_i64(), listed[0]["lines_removed"].as_i64()), (Some(4), Some(4)));
    for field in ["id", "taken_at", "sha256", "size", "lines_added", "lines_removed"] {
        assert!(listed[0].get(field).is_some(), "{field}");
    }
    assert!(listed[0].get("content").is_none());

    let diff = ok_json(&app, &admin, "GET", &format!("/api/netconfig/versions/{v2}/diff?against=previous"), None).await;
    assert_eq!((diff["from"].as_i64(), diff["to"].as_i64(), diff["added"].as_i64(), diff["removed"].as_i64()), (Some(v1), Some(v2), Some(4), Some(4)));
    let unified = diff["unified"].as_str().unwrap();
    assert!(unified.starts_with(&format!("--- version {v1}\n+++ version {v2}\n@@ -")), "{unified}");
    assert!(unified.contains("\n- shutdown\n") && unified.contains("\n+ no shutdown\n"), "{unified}");
    assert!(unified.contains("+! Last configuration change at 10:00:00 UTC Mon Nov 17 2026 by bob"), "who/when shown: {unified}");
    assert!(!unified.contains("newsecretvalue"));
    assert_eq!(ok_json(&app, &admin, "GET", &format!("/api/netconfig/versions/{v2}/diff"), None).await, diff, "previous is the default");
    let explicit = ok_json(&app, &admin, "GET", &format!("/api/netconfig/versions/{v1}/diff?against={v2}"), None).await;
    assert_eq!((explicit["from"].as_i64(), explicit["added"].as_i64()), (Some(v2), Some(4)));
    let baseline = ok_json(&app, &admin, "GET", &format!("/api/netconfig/versions/{v1}/diff"), None).await;
    assert_eq!(baseline["from"], Value::Null);
    let bad = send(&app, &admin, "GET", &format!("/api/netconfig/versions/{v1}/diff?against=x"), None).await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    let download = send(&app, &admin, "GET", &format!("/api/netconfig/versions/{v2}/download"), None).await;
    assert_eq!(download.status(), StatusCode::OK);
    assert_eq!(download.headers()["content-type"], "text/plain; charset=utf-8");
    assert_eq!(download.headers()["content-disposition"], format!("attachment; filename=\"netconfig-device{id}-version{v2}.txt\""));
    let body = axum::body::to_bytes(download.into_body(), usize::MAX).await.unwrap();
    assert!(String::from_utf8_lossy(&body).contains(" no shutdown\n"));

    let listed = ok_json(&app, &admin, "GET", "/api/netconfig/devices", None).await;
    let row = listed.as_array().unwrap().iter().find(|d| d["id"] == id).unwrap().clone();
    assert_eq!((row["versions_count"].as_i64(), row["last_change_at"].as_str()), (Some(2), listed_taken_at(&app, v2).await.as_deref()));

    // the device and everything it owns go together
    let removed = ok_json(&app, &admin, "DELETE", &format!("/api/netconfig/devices/{id}"), None).await;
    assert_eq!(removed["status"], "success");
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM netconfig_versions WHERE device_id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(left, 0);
    assert!(!std::fs::read_to_string(&known_hosts).unwrap().contains(&format!("omnia-netcfg-{id} ")));
    assert_eq!(send(&app, &admin, "GET", &format!("/api/netconfig/versions/{v1}"), None).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &admin, "DELETE", &format!("/api/netconfig/devices/{id}"), None).await.status(), StatusCode::NOT_FOUND);
    let _ = dir;
}

async fn listed_taken_at(app: &TestApp, version: i64) -> Option<String> {
    sqlx::query_scalar("SELECT taken_at FROM netconfig_versions WHERE id = ?").bind(version).fetch_optional(&app.pool).await.unwrap()
}

#[tokio::test]
async fn a_refused_view_full_falls_back_and_three_failures_alert_once() {
    fakes();
    let app = TestApp::new("netconfig-failures").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;

    std::fs::write(fakes().join("noviewfull/192.0.2.21"), "").unwrap();
    serve_config("192.0.2.21", "hostname old-ios\n");
    let id = ready_device(&app, &admin, json!({ "name": "old", "address": "192.0.2.21", "username": "omnia", "profile": "cisco_ios", "legacy_algorithms": true })).await;
    assert!(matches!(backup_device(&app.ctx, id).await.unwrap(), Some(Outcome::First { .. })));
    let commands: Vec<String> = calls("192.0.2.21").into_iter().map(|(c, _)| c).filter(|c| !c.is_empty()).collect();
    assert_eq!(commands, ["show running-config view full", "show running-config"]);
    let args = calls("192.0.2.21").pop().unwrap().1;
    assert!(args.contains("-o KexAlgorithms=+diffie-hellman-group14-sha1 -o HostKeyAlgorithms=+ssh-rsa"), "{args}");

    let down = ready_device(&app, &admin, json!({ "name": "edge", "address": "192.0.2.66", "username": "omnia", "profile": "generic" })).await;
    for round in 1..=4 {
        assert_eq!(backup_device(&app.ctx, down).await.unwrap(), Some(Outcome::Failed("unreachable")), "round {round}");
    }
    let alerts = threats(&app, "NETCONFIG_BACKUP_FAILING").await;
    assert_eq!(alerts.len(), 1, "alerted when the third failure is reached, not again");
    assert!(alerts[0].0.contains("edge") && alerts[0].0.contains("3 times") && alerts[0].0.contains("unreachable"), "{alerts:?}");
    assert_eq!(audit_count(&app, "netconfig_backup_failing").await, 1);
    let row = ok_json(&app, &admin, "GET", "/api/netconfig/devices", None).await;
    let row = row.as_array().unwrap().iter().find(|d| d["id"] == down).unwrap().clone();
    assert_eq!((row["last_status"].as_str(), row["last_error"].as_str()), (Some("failed"), Some("unreachable")));
    // the daily run takes every enabled device with an accepted key, one at a time
    let ran = omnia_backend_rust::netconfig::job::run_all(&app.ctx).await.unwrap();
    assert!(ran >= 2);
}

#[tokio::test]
async fn a_password_reaches_ssh_only_through_its_helper_and_is_never_shown() {
    fakes();
    let app = TestApp::new("netconfig-password").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;

    // `secret` is the password field; key authentication ignores one
    let keyed = ok_json(&app, &admin, "POST", "/api/netconfig/devices", Some(json!({ "address": "192.0.2.40", "username": "omnia", "secret": "ignored" }))).await;
    assert_eq!((keyed["auth"].as_str(), keyed["has_secret"].as_bool()), (Some("key"), Some(false)));
    let missing = send(&app, &admin, "POST", "/api/netconfig/devices", Some(json!({ "address": "192.0.2.41", "username": "omnia", "auth": "password" }))).await;
    assert_eq!(json_body(missing).await["detail"], "password_required");

    let body = json!({ "name": "fw1", "address": "192.0.2.30", "username": "omnia", "auth": "password", "secret": PASSWORD, "profile": "cisco_asa" });
    let created = send(&app, &admin, "POST", "/api/netconfig/devices", Some(body)).await;
    let created_text = String::from_utf8(axum::body::to_bytes(created.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
    assert!(!created_text.contains(PASSWORD), "{created_text}");
    let created: Value = serde_json::from_str(&created_text).unwrap();
    assert_eq!((created["auth"].as_str(), created["has_secret"].as_bool()), (Some("password"), Some(true)));
    let id = created["id"].as_i64().unwrap();
    let sealed: String = sqlx::query_scalar("SELECT secret_sealed FROM netconfig_devices WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert!(!sealed.contains(PASSWORD));
    assert_eq!(omnia_backend_rust::secret_box::open(&sealed).unwrap(), PASSWORD);
    let scanned = ok_json(&app, &admin, "POST", &format!("/api/netconfig/devices/{id}/hostkey/scan"), None).await;
    ok_json(&app, &admin, "POST", &format!("/api/netconfig/devices/{id}/hostkey/accept"), Some(json!({ "fingerprint_sha256": scanned["fingerprint_sha256"] }))).await;

    // ASA: a shell session fed the fixed script after the password; Omnia closes it at ": end"
    serve_config("192.0.2.30", ": Saved\n:\n: Serial Number: X\nASA Version 9.16(4)\n!\nhostname fw1\nenable password AbCdEf encrypted\nusername omnia password QwErTy encrypted privilege 15\nCryptochecksum:0a1b2c3d\n: end\n");
    let started = std::time::Instant::now();
    let done = ok_json(&app, &admin, "POST", &format!("/api/netconfig/devices/{id}/backup-now"), None).await;
    assert_eq!(done["last_status"], "ok", "{done}");
    assert!(started.elapsed() < std::time::Duration::from_secs(3), "the session is closed once the configuration is complete");
    assert!(std::fs::read_to_string(fakes().join("script.log")).unwrap().contains("terminal pager 0|show running-config\n"));
    let args = calls("192.0.2.30").pop().unwrap().1;
    assert!(args.contains("-tt") && args.contains("PubkeyAuthentication=no") && !args.contains(" -n "), "{args}");
    let versions = ok_json(&app, &admin, "GET", &format!("/api/netconfig/devices/{id}/versions"), None).await;
    let vid = versions[0]["id"].as_i64().unwrap();
    let text = ok_json(&app, &admin, "GET", &format!("/api/netconfig/versions/{vid}"), None).await["content"].as_str().unwrap().to_string();
    assert!(text.starts_with(": Saved\n") && text.ends_with(": end\n") && !text.contains("fw1#") && !text.contains("Cryptochecksum"), "{text}");
    assert!(!text.contains("AbCdEf") && !text.contains("QwErTy"), "{text}");

    // a password that changed on the device: refused, never retried in a loop
    let updated = ok_json(&app, &admin, "PUT", &format!("/api/netconfig/devices/{id}"), Some(json!({ "name": "fw1", "address": "192.0.2.30", "username": "omnia", "auth": "password", "secret": "wrong one" }))).await;
    assert_eq!(updated["host_key_accepted"], true, "same address: the key stays");
    assert_eq!(backup_device(&app.ctx, id).await.unwrap(), Some(Outcome::Failed("auth_failed")));
    // an empty secret keeps the stored one
    ok_json(&app, &admin, "PUT", &format!("/api/netconfig/devices/{id}"), Some(json!({ "name": "fw1", "address": "192.0.2.30", "username": "omnia", "auth": "password", "secret": "" }))).await;
    let kept: String = sqlx::query_scalar("SELECT secret_sealed FROM netconfig_devices WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(omnia_backend_rust::secret_box::open(&kept).unwrap(), "wrong one");

    // never on a command line, in ssh's environment, in a log, an answer or a file of Omnia
    let calls_log = std::fs::read_to_string(fakes().join("calls.log")).unwrap();
    let env_log = std::fs::read_to_string(fakes().join("env.log")).unwrap();
    assert!(env_log.contains("OMNIA_NETCONFIG_ASKPASS=") && env_log.contains("SSH_ASKPASS_REQUIRE=force"));
    for secret in [PASSWORD, "wrong one"] {
        assert!(!calls_log.contains(secret) && !env_log.contains(secret));
        let logged = String::from_utf8_lossy(&logs().lock().unwrap()).into_owned();
        assert!(!logged.contains(secret), "logged");
        let listed = send(&app, &admin, "GET", "/api/netconfig/devices", None).await;
        let listed = String::from_utf8(axum::body::to_bytes(listed.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(!listed.contains(secret));
        for entry in walk(&app.root.join("data")) {
            if entry.extension().is_some_and(|e| e == "db" || e == "db-wal" || e == "db-shm") {
                continue;
            }
            let bytes = std::fs::read(&entry).unwrap_or_default();
            assert!(!String::from_utf8_lossy(&bytes).contains(secret), "{}", entry.display());
        }
    }
}

fn walk(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            files.extend(walk(&path));
        } else {
            files.push(path);
        }
    }
    files
}

#[tokio::test]
async fn every_route_is_admin_only_and_settings_show_the_public_key() {
    fakes();
    let app = TestApp::new("netconfig-levels").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;
    let manager = session_with_user(&app.pool, "mgr", "Manager").await;
    let id = ok_json(&app, &admin, "POST", "/api/netconfig/devices", Some(json!({ "address": "192.0.2.50", "username": "omnia" }))).await["id"].as_i64().unwrap();
    for (method, uri) in [
        ("GET", "/api/netconfig/devices".to_string()),
        ("POST", "/api/netconfig/devices".into()),
        ("PUT", format!("/api/netconfig/devices/{id}")),
        ("DELETE", format!("/api/netconfig/devices/{id}")),
        ("POST", format!("/api/netconfig/devices/{id}/hostkey/scan")),
        ("POST", format!("/api/netconfig/devices/{id}/hostkey/accept")),
        ("POST", format!("/api/netconfig/devices/{id}/backup-now")),
        ("GET", format!("/api/netconfig/devices/{id}/versions")),
        ("GET", "/api/netconfig/versions/1".into()),
        ("GET", "/api/netconfig/versions/1/diff".into()),
        ("GET", "/api/netconfig/versions/1/download".into()),
        ("GET", "/api/netconfig/settings".into()),
        ("PUT", "/api/netconfig/settings".into()),
    ] {
        let response = send(&app, &manager, method, &uri, Some(json!({}))).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {uri}");
    }
    let settings = ok_json(&app, &admin, "GET", "/api/netconfig/settings", None).await;
    assert_eq!((settings["hour"].as_i64(), settings["enabled"].as_bool()), (Some(2), Some(true)));
    assert!(settings["public_key"].as_str().is_some_and(|k| k.starts_with("ssh-ed25519 ")), "{settings}");
    let saved = ok_json(&app, &admin, "PUT", "/api/netconfig/settings", Some(json!({ "hour": 23, "enabled": false }))).await;
    assert_eq!((saved["hour"].as_i64(), saved["enabled"].as_bool()), (Some(23), Some(false)));
    let bad = send(&app, &admin, "PUT", "/api/netconfig/settings", Some(json!({ "hour": 24 }))).await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    // a PUT changes only the fields it sends
    let paused = ok_json(&app, &admin, "PUT", &format!("/api/netconfig/devices/{id}"), Some(json!({ "enabled": false }))).await;
    assert_eq!(
        (paused["enabled"].as_bool(), paused["address"].as_str(), paused["username"].as_str(), paused["auth"].as_str()),
        (Some(false), Some("192.0.2.50"), Some("omnia"), Some("key")),
        "{paused}"
    );
    let renamed = ok_json(&app, &admin, "PUT", &format!("/api/netconfig/devices/{id}"), Some(json!({ "name": "core-sw" }))).await;
    assert_eq!((renamed["name"].as_str(), renamed["enabled"].as_bool()), (Some("core-sw"), Some(false)), "{renamed}");
    for (body, code) in [
        (json!({ "address": "192.0.2.51", "username": "omnia", "profile": "juniper" }), "invalid_profile"),
        (json!({ "address": "-oProxyCommand=x", "username": "omnia" }), "invalid_address"),
        (json!({ "address": "192.0.2.51", "username": "omnia", "asset_id": 999 }), "asset_not_found"),
        (json!({ "address": "192.0.2.50", "username": "omnia" }), "duplicate_device"),
    ] {
        let refused = send(&app, &admin, "POST", "/api/netconfig/devices", Some(body)).await;
        assert_eq!(json_body(refused).await["detail"], code);
    }
}

#[tokio::test]
async fn deleting_the_inventory_device_only_unlinks_it() {
    fakes();
    let app = TestApp::new("netconfig-asset").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;
    sqlx::query("INSERT INTO Asset_Hardware (ID, Nome, Tipo_Dispositivo) VALUES (5, '', 'Switch')").execute(&app.pool).await.unwrap();
    let device = ok_json(&app, &admin, "POST", "/api/netconfig/devices", Some(json!({ "address": "192.0.2.60", "username": "omnia", "asset_id": 5 }))).await;
    assert_eq!(device["asset_id"], 5);
    let mut conn = app.pool.acquire().await.unwrap();
    let removed = omnia_backend_rust::it_assets_delete::delete_with_links(&mut conn, 5, "", "").await.unwrap();
    drop(conn);
    assert_eq!(removed.unlinked, 1);
    let listed = ok_json(&app, &admin, "GET", "/api/netconfig/devices", None).await;
    let row = listed.as_array().unwrap().iter().find(|d| d["id"] == device["id"]).unwrap().clone();
    assert_eq!(row["asset_id"], Value::Null, "the device stays, unlinked");
}
