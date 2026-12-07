// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! SSH server inventory (session 19f, part A) against fake `ssh`, `ssh-keyscan` and `ssh-keygen`
//! programs put first on PATH: shell scripts that print fixture output and log their arguments.
//! No real server, no real SSH connection: the probe of "Test connection" (session 20a-ssh) only
//! ever meets local listeners on 127.0.0.1. The fake `ssh` checks the host key like
//! `StrictHostKeyChecking=yes` does: the alias and the key it "serves" must be in the known_hosts
//! file it was given.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use base64::Engine;
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use omnia_backend_rust::host_inventory::collect::collect_host;
use omnia_backend_rust::host_inventory::ssh::{fingerprint, Command};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;
use tower::ServiceExt;

/// An Ed25519 public key blob (base64) with 32 bytes of `fill`.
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

const FAKE_SSH: &str = r##"#!/bin/sh
DIR='@DIR@'
kh=''; alias=''; prev=''; key=''; host=''; cmd=''; after=0; password_auth=0
for a in "$@"; do
  if [ "$after" = 1 ]; then
    if [ -z "$host" ]; then host="$a"; else cmd="$a"; fi
    continue
  fi
  case "$a" in
    --) after=1 ;;
    UserKnownHostsFile=*) kh=$(printf '%s' "${a#UserKnownHostsFile=}" | tr -d '"') ;;
    HostKeyAlias=*) alias="${a#HostKeyAlias=}" ;;
    PubkeyAuthentication=no) password_auth=1 ;;
  esac
  [ "$prev" = "-i" ] && key="$a"
  prev="$a"
done
printf '%s|%s|%s\n' "$host" "$cmd" "$*" >> "$DIR/calls.log"
if [ "$host" = 192.0.2.12 ]; then
  echo "ssh: connect to host 192.0.2.12 port 22: No route to host" >&2; exit 255
fi
served=$(cat "$DIR/served/$host" 2>/dev/null || cat "$DIR/served/default")
if ! grep -qxF "$alias ssh-ed25519 $served" "$kh" 2>/dev/null; then
  if grep -q "^$alias " "$kh" 2>/dev/null; then
    echo "@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@" >&2
  else
    echo "No ED25519 host key is known for $alias and you have requested strict checking." >&2
  fi
  echo "Host key verification failed." >&2; exit 255
fi
if [ "$host" = 192.0.2.11 ]; then
  echo "omnia@192.0.2.11: Permission denied (publickey)." >&2; exit 255
fi
if [ "$host" = 192.0.2.15 ]; then
  echo "This account is currently not available."; exit 1
fi
if [ "$password_auth" = 1 ]; then
  if [ "$SSH_ASKPASS_REQUIRE" != force ] || [ "$OMNIA_SSH_PASSWORD" != 'pw ok' ]; then
    echo "omnia@$host: Permission denied (password)." >&2; exit 255
  fi
elif [ ! -f "$key" ]; then
  echo "omnia@$host: Permission denied (publickey)." >&2; exit 255
fi
case "$cmd" in
  *"cat /etc/os-release") printf 'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n' ;;
  *"sh -c 'for c in"*) [ "$host" = 192.0.2.14 ] || printf 'dpkg-query\napt-get\nss\n' ;;
  *"dpkg-query -W"*)
    if [ "$host" = 192.0.2.13 ]; then head -c 5000000 /dev/zero | tr '\0' 'a'
    else printf 'ii \topenssh-server\t1:9.2p1-2+deb12u3\nii \tnginx\t1.22.1-9\nrc \told-removed\t1.0-1\n'; fi ;;
  *"ss -H -tulpn") printf 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=812,fd=3))\n' ;;
  *"ss -H -tnp state established") printf '0 0 10.0.0.5:22 10.0.0.9:50122 users:(("sshd",pid=990,fd=4))\n' ;;
  *"apt-get -s"*) printf 'Inst openssl [3.0.11-1~deb12u1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])\n' ;;
  *"sshd -T"*) printf '#omnia-main\nInclude /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\nUsePAM yes\n#omnia-dropin\nPasswordAuthentication yes\n' ;;
  *"systemctl is-active"*) printf 'unit fail2ban.service inactive \nunit crowdsec.service inactive \nunit unattended-upgrades.service active enabled\nAPT::Periodic::Unattended-Upgrade "1";\n' ;;
  *) echo "sh: 1: unexpected: not found" >&2; exit 127 ;;
esac
exit 0
"##;

const FAKE_KEYSCAN: &str = r##"#!/bin/sh
DIR='@DIR@'
host=''; after=0
for a in "$@"; do
  if [ "$after" = 1 ]; then host="$a"; fi
  if [ "$a" = "--" ]; then after=1; fi
done
printf '%s|keyscan|%s\n' "$host" "$*" >> "$DIR/calls.log"
[ "$host" = 192.0.2.12 ] && exit 0
[ "$host" = 127.0.0.1 ] && exit 0
served=$(cat "$DIR/served/$host" 2>/dev/null || cat "$DIR/served/default")
echo "# $host:22 SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3" >&2
echo "$host ssh-ed25519 $served"
"##;

const FAKE_KEYGEN: &str = r##"#!/bin/sh
DIR='@DIR@'
f=''; prev=''
for a in "$@"; do
  if [ "$prev" = "-f" ]; then f="$a"; fi
  prev="$a"
done
printf 'keygen|%s\n' "$*" >> "$DIR/calls.log"
printf 'FAKE PRIVATE KEY\n' > "$f"
printf 'ssh-ed25519 %s omnia-inventory\n' "$(cat "$DIR/own_key")" > "$f.pub"
"##;

/// The fake programs' folder, first on PATH for this whole test binary.
fn fakes() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("omnia-fake-ssh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("served")).unwrap();
        std::fs::write(dir.join("served/default"), ed25519_b64(1)).unwrap();
        std::fs::write(dir.join("own_key"), ed25519_b64(42)).unwrap();
        std::fs::write(dir.join("calls.log"), "").unwrap();
        for (name, body) in [("ssh", FAKE_SSH), ("ssh-keyscan", FAKE_KEYSCAN), ("ssh-keygen", FAKE_KEYGEN)] {
            let path = dir.join(name);
            std::fs::write(&path, body.replace("@DIR@", &dir.to_string_lossy())).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        let path = format!("{}:{}", dir.display(), std::env::var("PATH").unwrap_or_default());
        std::env::set_var("PATH", path);
        std::env::set_var("OMNIA_TESTING", "1");
        dir
    })
}

/// The fake ssh calls made for `host`: (remote command, all arguments).
fn calls(host: &str) -> Vec<(String, String)> {
    std::fs::read_to_string(fakes().join("calls.log"))
        .unwrap()
        .lines()
        .filter_map(|line| {
            let mut fields = line.splitn(3, '|');
            let (h, cmd, args) = (fields.next()?, fields.next()?, fields.next()?);
            (h == host).then(|| (cmd.to_string(), args.to_string()))
        })
        .collect()
}

fn serve(host: &str, fill: u8) {
    std::fs::write(fakes().join("served").join(host), ed25519_b64(fill)).unwrap();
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

async fn add_host(app: &TestApp, admin: &str, body: Value) -> i64 {
    let response = send(app, admin, "POST", "/api/host-inventory/ssh-hosts", Some(body)).await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await["id"].as_i64().unwrap()
}

async fn hosts(app: &TestApp, admin: &str) -> Vec<Value> {
    let response = send(app, admin, "GET", "/api/host-inventory/ssh-hosts", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await["hosts"].as_array().unwrap().clone()
}

async fn host(app: &TestApp, admin: &str, id: i64) -> Value {
    hosts(app, admin).await.into_iter().find(|h| h["id"] == id).unwrap()
}

/// "Test connection" and accepting the key it showed.
async fn pin(app: &TestApp, admin: &str, id: i64) -> Value {
    let tested = json_body(send(app, admin, "POST", &format!("/api/host-inventory/ssh-hosts/{id}/test"), None).await).await;
    let sha = tested["pending_host_key_sha256"].as_str().unwrap().to_string();
    let accepted = send(app, admin, "POST", &format!("/api/host-inventory/ssh-hosts/{id}/accept-key"), Some(json!({ "fingerprint": sha }))).await;
    assert_eq!(accepted.status(), StatusCode::OK);
    tested
}

async fn meta_count(app: &TestApp, id: i64) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM host_inventory_meta WHERE source_kind = 'ssh' AND source_id = ?").bind(id).fetch_one(&app.pool).await.unwrap()
}

#[tokio::test]
async fn key_hosts_are_collected_only_with_an_accepted_host_key() {
    fakes();
    let app = TestApp::new("ssh-inventory-flow").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;

    // Omnia's own key: created on first use, only the public part is shown
    let key = json_body(send(&app, &admin, "GET", "/api/host-inventory/ssh-key", None).await).await;
    assert_eq!(key["public_key"], format!("ssh-ed25519 {} omnia-inventory", ed25519_b64(42)));
    assert_eq!(key["fingerprint"], sha256_of(&ed25519_b64(42)));
    let line = key["authorized_keys_line"].as_str().unwrap();
    assert!(line.starts_with(&format!("restrict,from=\"{}\" ssh-ed25519 ", key["omnia_ip"].as_str().unwrap())), "{line}");
    assert!(!key.to_string().contains("PRIVATE"));
    let private = app.root.join("data/keys/omnia_ssh_ed25519");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&private).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // a second call reuses the pair
    send(&app, &admin, "GET", "/api/host-inventory/ssh-key", None).await;
    let keygen_calls = std::fs::read_to_string(fakes().join("calls.log")).unwrap().lines().filter(|l| l.starts_with("keygen|")).count();
    assert!(keygen_calls >= 1);
    assert!(std::fs::read_to_string(fakes().join("calls.log")).unwrap().contains(&format!("-t ed25519 -N  -C omnia-inventory -f {}", private.display())));

    let id = add_host(&app, &admin, json!({ "name": "db <01>", "address": "192.0.2.10", "username": "omnia" })).await;
    let listed = host(&app, &admin, id).await;
    assert_eq!((listed["host_key_state"].as_str(), listed["auth"].as_str(), listed["password_set"].as_bool()), (Some("unknown"), Some("key"), Some(false)));

    // never collected without an accepted key, and never even connected
    let refused = collect_host(&app.ctx, id).await.unwrap().unwrap();
    assert_eq!(refused, json!({ "ok": false, "error": "host_key_unknown" }));
    assert!(calls("192.0.2.10").is_empty());

    // "Test connection" reads the key and shows its fingerprint; it waits for an Admin
    let tested = json_body(send(&app, &admin, "POST", &format!("/api/host-inventory/ssh-hosts/{id}/test"), None).await).await;
    assert_eq!(tested["fingerprint"], sha256_of(&ed25519_b64(1)));
    assert_eq!(tested["key_state"], "unknown", "read but not accepted yet");
    assert_eq!((tested["host_key_state"].as_str(), tested["ok"].as_bool(), tested["error"].as_str()), (Some("awaiting_acceptance"), Some(false), Some("host_key_unknown")));
    let keyscan = calls("192.0.2.10");
    assert_eq!(keyscan.len(), 1);
    assert_eq!(keyscan[0], ("keyscan".to_string(), "-T 10 -p 22 -t ed25519,ecdsa,rsa -- 192.0.2.10".to_string()));
    assert_eq!(collect_host(&app.ctx, id).await.unwrap().unwrap()["error"], "host_key_unknown");

    // the Admin must name the fingerprint shown
    let wrong = send(&app, &admin, "POST", &format!("/api/host-inventory/ssh-hosts/{id}/accept-key"), Some(json!({ "sha256": sha256_of(&ed25519_b64(2)) }))).await;
    assert_eq!(wrong.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(wrong).await["code"], "fingerprint_mismatch");
    let accepted = send(&app, &admin, "POST", &format!("/api/host-inventory/ssh-hosts/{id}/accept-key"), Some(json!({ "fingerprint": tested["fingerprint"] }))).await;
    assert_eq!(json_body(accepted).await["key_state"], "pinned");
    let known_hosts = std::fs::read_to_string(app.root.join("data/ssh_inventory/known_hosts")).unwrap();
    assert_eq!(known_hosts, format!("omnia-ssh-{id} ssh-ed25519 {}\n", ed25519_b64(1)));

    // a test with the accepted key logs in once with the fixed os-release command
    let retest = json_body(send(&app, &admin, "POST", &format!("/api/host-inventory/ssh-hosts/{id}/test"), None).await).await;
    assert_eq!((retest["ok"].as_bool(), retest["host_key_state"].as_str()), (Some(true), Some("pinned")));

    // the collection: exactly the fixed commands, in order, each with the pinned file
    let before = calls("192.0.2.10").len();
    let outcome = collect_host(&app.ctx, id).await.unwrap().unwrap();
    assert_eq!(outcome["ok"], true, "{outcome}");
    assert_eq!(outcome["error"], Value::Null);
    let parts = &outcome["parts"];
    for part in ["os_release", "tools", "packages", "ports", "connections", "security_updates", "sshd", "services"] {
        assert_eq!(parts[part], "ok", "{part}: {outcome}");
    }
    let made: Vec<(String, String)> = calls("192.0.2.10").into_iter().skip(before).collect();
    let commands: Vec<&str> = made.iter().map(|(cmd, _)| cmd.as_str()).collect();
    assert_eq!(
        commands,
        [Command::OsRelease, Command::Tools, Command::Dpkg, Command::Listening, Command::Established, Command::AptUpdates, Command::SshdConfig, Command::Services]
            .map(Command::script)
    );
    for (_, args) in &made {
        assert!(args.contains("-o StrictHostKeyChecking=yes") && args.contains(&format!("-o HostKeyAlias=omnia-ssh-{id}")), "{args}");
        assert!(args.contains("-o BatchMode=yes") && args.contains(&format!("-i {}", private.display())), "{args}");
        assert!(args.contains(&format!("UserKnownHostsFile=\"{}\"", app.root.join("data/ssh_inventory/known_hosts").display())), "{args}");
        assert!(!args.contains("accept-new"));
    }
    // the snapshot, read by part C's parsers: installed packages only, ports, connections, updates
    assert_eq!(meta_count(&app, id).await, 1);
    assert_eq!((outcome["packages"].as_i64(), outcome["ports"].as_i64(), outcome["connections"].as_i64(), outcome["security_updates"].as_i64()), (Some(2), Some(1), Some(1), Some(1)));
    let names: Vec<String> = sqlx::query_scalar("SELECT name FROM host_packages WHERE source_kind = 'ssh' AND source_id = ? ORDER BY name").bind(id).fetch_all(&app.pool).await.unwrap();
    assert_eq!(names, ["nginx", "openssh-server"]);
    let process: Option<String> = sqlx::query_scalar("SELECT process FROM host_ports WHERE source_kind = 'ssh' AND source_id = ? AND port = 22").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(process.as_deref(), Some("sshd"));
    let os_id: String = sqlx::query_scalar("SELECT os_id FROM host_inventory_meta WHERE source_kind = 'ssh' AND source_id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(os_id, "debian");
    let (collected_at, error): (String, Option<String>) =
        sqlx::query_as("SELECT collected_at, last_error FROM host_inventory_meta WHERE source_kind = 'ssh' AND source_id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!((error, collected_at.len()), (None, 20));
    let listed = host(&app, &admin, id).await;
    assert_eq!((listed["last_error"].clone(), listed["last_collected_at"].as_str()), (Value::Null, Some(collected_at.as_str())));
    assert_eq!(listed["snapshot_at"].as_str(), Some(collected_at.as_str()));
    // session 20a-net: the public server checks, decided when read, each with its command
    let detail = json_body(send(&app, &admin, "GET", &format!("/api/host-inventory/hosts/ssh/{id}"), None).await).await;
    let checks = &detail["server_checks"];
    let found: Vec<(&str, &str)> = checks["to_fix"].as_array().unwrap().iter().map(|f| (f["check"].as_str().unwrap(), f["severity"].as_str().unwrap())).collect();
    assert_eq!(found, [("ssh_password_authentication", "high"), ("intrusion_ban", "medium"), ("ssh_permit_root_login", "low")], "{checks}");
    assert_eq!(checks["to_fix"][1]["fix"], "sudo apt-get install -y fail2ban && sudo systemctl enable --now fail2ban");
    assert_eq!(checks["not_checked"], json!([]), "port 22 is expected, updates are automatic");

    // the server shows another key: host_key_changed, its fingerprint waits, nothing is collected
    serve("192.0.2.10", 2);
    let changed = collect_host(&app.ctx, id).await.unwrap().unwrap();
    assert_eq!(changed, json!({ "ok": false, "error": "host_key_changed" }));
    let listed = host(&app, &admin, id).await;
    assert_eq!((listed["host_key_state"].as_str(), listed["last_error"].as_str()), (Some("changed"), Some("host_key_changed")));
    assert_eq!(listed["key_state"], "changed");
    assert_eq!(listed["pending_host_key_sha256"], sha256_of(&ed25519_b64(2)));
    assert_eq!(listed["host_key_sha256"], sha256_of(&ed25519_b64(1)), "the old key stays pinned");
    assert_eq!(listed["snapshot_at"].as_str(), Some(collected_at.as_str()), "the last snapshot stays");
    // no connection at all until an Admin accepts the new key
    let made = calls("192.0.2.10").len();
    assert_eq!(collect_host(&app.ctx, id).await.unwrap().unwrap()["error"], "host_key_changed");
    assert_eq!(calls("192.0.2.10").len(), made);
    let accepted = send(&app, &admin, "POST", &format!("/api/host-inventory/ssh-hosts/{id}/accept-key"), Some(json!({ "sha256": sha256_of(&ed25519_b64(2)) }))).await;
    assert_eq!(accepted.status(), StatusCode::OK);
    assert_eq!(host(&app, &admin, id).await["last_error"], Value::Null);
    assert_eq!(collect_host(&app.ctx, id).await.unwrap().unwrap()["ok"], true);

    // "Collect now" runs in the background and shows up in the list
    let started = send(&app, &admin, "POST", &format!("/api/host-inventory/ssh-hosts/{id}/collect"), None).await;
    assert_eq!(started.status(), StatusCode::ACCEPTED);
    for _ in 0..100 {
        if !host(&app, &admin, id).await["collecting"].as_bool().unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(host(&app, &admin, id).await["collecting"], false);

    // a new address is another machine: key and snapshot are dropped
    let moved = send(&app, &admin, "PUT", &format!("/api/host-inventory/ssh-hosts/{id}"), Some(json!({ "address": "192.0.2.20", "username": "omnia" }))).await;
    assert_eq!(json_body(moved).await["host_key_reset"], true);
    assert_eq!(host(&app, &admin, id).await["host_key_state"], "unknown");
    assert_eq!(meta_count(&app, id).await, 0);
    assert_eq!(std::fs::read_to_string(app.root.join("data/ssh_inventory/known_hosts")).unwrap(), "");

    let removed = send(&app, &admin, "DELETE", &format!("/api/host-inventory/ssh-hosts/{id}"), None).await;
    assert_eq!(removed.status(), StatusCode::OK);
    assert!(hosts(&app, &admin).await.is_empty());
}

#[tokio::test]
async fn connection_failures_are_fixed_codes_and_keep_the_last_snapshot() {
    fakes();
    let app = TestApp::new("ssh-inventory-errors").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;
    let denied = add_host(&app, &admin, json!({ "address": "192.0.2.11", "username": "omnia" })).await;
    let huge = add_host(&app, &admin, json!({ "address": "192.0.2.13", "username": "omnia" })).await;
    let bare = add_host(&app, &admin, json!({ "address": "192.0.2.14", "username": "omnia" })).await;
    let nologin = add_host(&app, &admin, json!({ "address": "192.0.2.15", "username": "omnia" })).await;

    // no key can be read: "Test connection" probes the port to say why (local listeners only)
    let closed_port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_port = silent.local_addr().unwrap().port();
    // a forward that accepts and hangs up without a word
    let forward = tokio::spawn(async move {
        loop {
            drop(silent.accept().await);
        }
    });
    let closed = add_host(&app, &admin, json!({ "address": "127.0.0.1", "port": closed_port, "username": "omnia" })).await;
    let no_ssh = add_host(&app, &admin, json!({ "address": "127.0.0.1", "port": silent_port, "username": "omnia" })).await;
    for (id, code) in [(closed, "port_closed"), (no_ssh, "no_ssh_banner")] {
        let tested = json_body(send(&app, &admin, "POST", &format!("/api/host-inventory/ssh-hosts/{id}/test"), None).await).await;
        assert_eq!((tested["ok"].as_bool(), tested["error"].as_str(), tested["host_key_state"].as_str()), (Some(false), Some(code), Some("unknown")));
        assert_eq!(tested["fingerprint"], Value::Null, "nothing to accept");
    }
    forward.abort();

    for id in [denied, huge, bare, nologin] {
        pin(&app, &admin, id).await;
    }
    // "Test connection" names the refused key; the collection keeps its code
    let tested = json_body(send(&app, &admin, "POST", &format!("/api/host-inventory/ssh-hosts/{denied}/test"), None).await).await;
    assert_eq!((tested["ok"].as_bool(), tested["error"].as_str(), tested["key_state"].as_str()), (Some(false), Some("auth_refused"), Some("pinned")));
    let outcome = collect_host(&app.ctx, denied).await.unwrap().unwrap();
    assert_eq!(outcome, json!({ "ok": false, "error": "auth_failed" }));
    // an account without a login shell (nologin answers with status 1)
    let tested = json_body(send(&app, &admin, "POST", &format!("/api/host-inventory/ssh-hosts/{nologin}/test"), None).await).await;
    assert_eq!((tested["ok"].as_bool(), tested["error"].as_str()), (Some(false), Some("account_locked_or_missing")));
    assert_eq!(collect_host(&app.ctx, nologin).await.unwrap().unwrap(), json!({ "ok": false, "error": "account_locked_or_missing" }));
    assert_eq!(calls("192.0.2.15").iter().filter(|(cmd, _)| cmd != "keyscan").count(), 2, "the test and one command of the collection");
    assert_eq!(meta_count(&app, denied).await, 0, "nothing stored for a failed login");
    assert_eq!(calls("192.0.2.11").iter().filter(|(cmd, _)| cmd != "keyscan").count(), 2, "the test, then the collection ends at its first refusal");

    // too much output: that part is an error, the rest is stored with it
    let outcome = collect_host(&app.ctx, huge).await.unwrap().unwrap();
    assert_eq!((outcome["ok"].as_bool(), outcome["error"].as_str()), (Some(false), Some("output_too_large")));
    assert_eq!((outcome["parts"]["packages"].as_str(), outcome["parts"]["ports"].as_str()), (Some("output_too_large"), Some("ok")));
    assert_eq!(meta_count(&app, huge).await, 1);
    let stored: Option<String> = sqlx::query_scalar("SELECT last_error FROM host_inventory_meta WHERE source_kind = 'ssh' AND source_id = ?").bind(huge).fetch_one(&app.pool).await.unwrap();
    assert_eq!(stored.as_deref(), Some("output_too_large"));

    // a server without dpkg/rpm/apk and without ss: not_supported, never a false OK
    let outcome = collect_host(&app.ctx, bare).await.unwrap().unwrap();
    assert_eq!(outcome["error"], "not_supported");
    for part in ["packages", "ports", "connections", "security_updates"] {
        assert_eq!(outcome["parts"][part], "not_supported", "{part}");
    }
    let sent: Vec<String> = calls("192.0.2.14").into_iter().map(|(cmd, _)| cmd).filter(|c| c != "keyscan").collect();
    assert_eq!(
        sent,
        [Command::OsRelease.script(), Command::Tools.script(), Command::SshdConfig.script(), Command::Services.script()],
        "os-release, the tool check and the two public server checks only"
    );
    assert_eq!(host(&app, &admin, bare).await["last_error"], "not_supported");
}

#[tokio::test]
async fn passwords_are_sealed_never_returned_and_reach_ssh_only_through_askpass() {
    fakes();
    let app = TestApp::new("ssh-inventory-password").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;
    let operator = session_with_user(&app.pool, "worker", "Worker").await;

    let missing = send(&app, &admin, "POST", "/api/host-inventory/ssh-hosts", Some(json!({ "address": "192.0.2.30", "username": "omnia", "auth": "password" }))).await;
    assert_eq!(json_body(missing).await["detail"], "password_required");
    let id = add_host(&app, &admin, json!({ "address": "192.0.2.30", "username": "omnia", "auth": "password", "password": "pw ok" })).await;
    let sealed: String = sqlx::query_scalar("SELECT password_sealed FROM ssh_hosts WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert!(sealed.starts_with("sb1:") && !sealed.contains("pw ok"));
    let list = send(&app, &admin, "GET", "/api/host-inventory/ssh-hosts", None).await;
    let text = json_body(list).await.to_string();
    assert!(!text.contains("pw ok") && !text.contains("sb1:") && !text.contains("password_sealed"), "{text}");
    assert_eq!(host(&app, &admin, id).await["password_set"], true);

    pin(&app, &admin, id).await;
    assert_eq!(collect_host(&app.ctx, id).await.unwrap().unwrap()["ok"], true);
    for (_, args) in calls("192.0.2.30").into_iter().filter(|(cmd, _)| cmd != "keyscan") {
        assert!(!args.contains("pw ok") && args.contains("PubkeyAuthentication=no") && !args.contains("BatchMode"), "{args}");
    }
    // an empty password on update keeps the stored one
    let kept = send(&app, &admin, "PUT", &format!("/api/host-inventory/ssh-hosts/{id}"), Some(json!({ "address": "192.0.2.30", "username": "omnia", "auth": "password" }))).await;
    assert_eq!(kept.status(), StatusCode::OK);
    assert_eq!(collect_host(&app.ctx, id).await.unwrap().unwrap()["ok"], true);
    // switching to key authentication drops it
    send(&app, &admin, "PUT", &format!("/api/host-inventory/ssh-hosts/{id}"), Some(json!({ "address": "192.0.2.30", "username": "omnia", "auth": "key" }))).await;
    let sealed: Option<String> = sqlx::query_scalar("SELECT password_sealed FROM ssh_hosts WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(sealed, None);

    // hosts, credentials and the key are Admin only, reads included
    for (method, uri) in [("GET", "/api/host-inventory/ssh-hosts"), ("GET", "/api/host-inventory/ssh-key"), ("GET", "/api/host-inventory/ssh-settings")] {
        assert_eq!(send(&app, &operator, method, uri, None).await.status(), StatusCode::FORBIDDEN, "{uri}");
    }
    let collect = send(&app, &operator, "POST", &format!("/api/host-inventory/ssh-hosts/{id}/collect"), None).await;
    assert_eq!(collect.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn hostile_input_is_refused_before_anything_runs() {
    fakes();
    let app = TestApp::new("ssh-inventory-input").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;
    for (body, code) in [
        (json!({ "address": "-oProxyCommand=touch /tmp/x", "username": "omnia" }), "invalid_address"),
        (json!({ "address": "192.0.2.40; id", "username": "omnia" }), "invalid_address"),
        (json!({ "address": "192.0.2.40", "username": "-oProxyCommand=x" }), "invalid_username"),
        (json!({ "address": "192.0.2.40", "username": "root" }), "root_not_allowed"),
        (json!({ "address": "192.0.2.40", "username": "omnia", "port": 70000 }), "invalid_port"),
        (json!({ "address": "192.0.2.40", "username": "omnia", "auth": "agent" }), "invalid_auth"),
    ] {
        let response = send(&app, &admin, "POST", "/api/host-inventory/ssh-hosts", Some(body)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["code"], code);
    }
    add_host(&app, &admin, json!({ "address": "192.0.2.40", "username": "omnia" })).await;
    let twice = send(&app, &admin, "POST", "/api/host-inventory/ssh-hosts", Some(json!({ "address": "192.0.2.40", "username": "x" }))).await;
    assert_eq!(twice.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(twice).await["detail"], "duplicate_host");
    assert!(calls("192.0.2.40").is_empty());

    let settings = send(&app, &admin, "PUT", "/api/host-inventory/ssh-settings", Some(json!({ "interval_minutes": 5 }))).await;
    assert_eq!(json_body(settings).await["detail"], "invalid_interval");
    let settings = json_body(send(&app, &admin, "PUT", "/api/host-inventory/ssh-settings", Some(json!({ "interval_minutes": 60 }))).await).await;
    assert_eq!((settings["interval_minutes"].as_i64(), settings["enabled"].as_bool(), settings["job_active"].as_bool()), (Some(60), Some(true), Some(false)));
    let off = json_body(send(&app, &admin, "PUT", "/api/host-inventory/ssh-settings", Some(json!({ "enabled": false }))).await).await;
    assert_eq!((off["enabled"].as_bool(), off["interval_minutes"].as_i64()), (Some(false), Some(60)));
    let listed = json_body(send(&app, &admin, "GET", "/api/host-inventory/ssh-hosts", None).await).await;
    assert_eq!(listed["settings"]["enabled"], false);
    let missing = send(&app, &admin, "POST", "/api/host-inventory/ssh-hosts/999/collect", None).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert_eq!(json_body(missing).await["error"], "host_not_found");
}

#[tokio::test]
async fn the_address_the_server_sees_omnia_from_drives_the_line_and_the_blocks() {
    fakes();
    let app = TestApp::new("ssh-inventory-onboarding").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;
    let key_b64 = ed25519_b64(42);

    // without anything stored: the detected address, the blocks of the three families, the fingerprint
    let key = json_body(send(&app, &admin, "GET", "/api/host-inventory/ssh-key", None).await).await;
    let detected = key["omnia_ip"].as_str().unwrap().to_string();
    assert_eq!((key["from"].as_str(), key["default_from"].clone(), key["account"].as_str()), (Some(detected.as_str()), Value::Null, Some("omnia-inventory")));
    assert_eq!(key["fingerprint"], sha256_of(&key_b64));

    // another address (a port forward): the line and every block follow it
    let key = json_body(send(&app, &admin, "GET", "/api/host-inventory/ssh-key?from=192.168.122.1,10.8.0.0%2F24", None).await).await;
    let line = format!("restrict,from=\"192.168.122.1,10.8.0.0/24\" ssh-ed25519 {key_b64} omnia-inventory");
    assert_eq!(key["authorized_keys_line"], line.as_str());
    for family in ["debian", "rhel", "alpine"] {
        let block = key["prepare"][family].as_str().unwrap();
        assert!(block.contains(&format!("printf '%s\\n' '{line}' > \"$H/.ssh/authorized_keys\"")), "{family}: {block}");
        assert!(block.ends_with("ssh-keygen -lf \"$H/.ssh/authorized_keys\"\n)\n"), "{family}");
    }
    assert!(key["prepare"]["alpine"].as_str().unwrap().contains("adduser -D -s /bin/sh omnia-inventory"));

    // hostile or wrong values never reach a line or a block
    for bad in ["10.0.0.1%22%20ssh-rsa%20AAAA", "10.0.0.1'%3Bid%3B'", "", "omnia.lan", "10.0.0.5%2F24"] {
        let refused = send(&app, &admin, "GET", &format!("/api/host-inventory/ssh-key?from={bad}"), None).await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(json_body(refused).await["code"], "invalid_from", "{bad}");
    }

    // the installation's default: stored normalized, used without a query, cleared by an empty value
    let refused = send(&app, &admin, "PUT", "/api/host-inventory/ssh-settings", Some(json!({ "from": "10.0.0.1\" x" }))).await;
    assert_eq!(json_body(refused).await["detail"], "invalid_from");
    let saved = json_body(send(&app, &admin, "PUT", "/api/host-inventory/ssh-settings", Some(json!({ "from": " 192.168.122.1 " }))).await).await;
    assert_eq!(saved["from"], "192.168.122.1");
    let key = json_body(send(&app, &admin, "GET", "/api/host-inventory/ssh-key", None).await).await;
    assert_eq!((key["from"].as_str(), key["default_from"].as_str()), (Some("192.168.122.1"), Some("192.168.122.1")));
    assert!(key["authorized_keys_line"].as_str().unwrap().starts_with("restrict,from=\"192.168.122.1\" "));
    let listed = json_body(send(&app, &admin, "GET", "/api/host-inventory/ssh-hosts", None).await).await;
    assert_eq!(listed["settings"]["from"], "192.168.122.1");
    let cleared = json_body(send(&app, &admin, "PUT", "/api/host-inventory/ssh-settings", Some(json!({ "from": "" }))).await).await;
    assert_eq!(cleared["from"], Value::Null);
    let key = json_body(send(&app, &admin, "GET", "/api/host-inventory/ssh-key", None).await).await;
    assert_eq!(key["from"].as_str(), Some(detected.as_str()), "back to the detected address");

    // one server's own address: stored with it, kept when the form does not send it, cleared by ""
    let id = add_host(&app, &admin, json!({ "address": "192.0.2.50", "username": "omnia-inventory", "from": "203.0.113.7" })).await;
    assert_eq!(host(&app, &admin, id).await["from_address"], "203.0.113.7");
    let kept = send(&app, &admin, "PUT", &format!("/api/host-inventory/ssh-hosts/{id}"), Some(json!({ "address": "192.0.2.50", "username": "omnia-inventory" }))).await;
    assert_eq!(kept.status(), StatusCode::OK);
    assert_eq!(host(&app, &admin, id).await["from_address"], "203.0.113.7");
    let refused = send(&app, &admin, "PUT", &format!("/api/host-inventory/ssh-hosts/{id}"), Some(json!({ "address": "192.0.2.50", "username": "omnia-inventory", "from": "x\"y" }))).await;
    assert_eq!(json_body(refused).await["code"], "invalid_from");
    send(&app, &admin, "PUT", &format!("/api/host-inventory/ssh-hosts/{id}"), Some(json!({ "address": "192.0.2.50", "username": "omnia-inventory", "from": "" }))).await;
    assert_eq!(host(&app, &admin, id).await["from_address"], Value::Null);
    assert!(calls("192.0.2.50").is_empty(), "nothing connects");
}
