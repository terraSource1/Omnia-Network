// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! One-command agent install (agent_install): the scripts and packages are public only while the
//! endpoint agents are on and only to GET; a missing package is a clear 404; the scripts carry
//! Omnia's URL, the public key and the package's SHA-256 but never a code; the package list is
//! Admin only; the public routes are rate limited per address. The private CA root (`ca.pem`) is
//! served only when present, its fingerprint (SHA-256 of the file) goes into the scripts and the
//! package list, and `agent_dist.sh --ca` / `--ca-from-caddy` refuse anything but one CA certificate.
//! The Linux script installs a systemd unit or an OpenRC service script and stops with one clear
//! line when neither service manager is there.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::{endpoint_agents, sessions};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

const PACKAGE_BYTES: &[u8] = b"\x7fELF fake agent for the install test";

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    app
}

async fn admin(app: &TestApp, role: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let token = sessions::create(&app.pool, "someone", role, "10.99.0.7").await.unwrap();
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

/// A device on the LAN with no session, asking Omnia at `host`.
async fn device(app: &TestApp, peer: &str, method: &str, uri: &str, host: &str) -> (StatusCode, Vec<u8>, Option<String>) {
    let request = Request::builder().method(method).uri(uri).header("host", host).body(Body::empty()).unwrap();
    let response = app.from(peer).oneshot(request).await.unwrap();
    let status = response.status();
    let content_type = response.headers().get("content-type").and_then(|v| v.to_str().ok()).map(str::to_string);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap().to_vec();
    (status, bytes, content_type)
}

async fn enable(app: &TestApp) {
    let (status, body) = admin(app, "Administrator", "PUT", "/api/endpoint/settings", Some(json!({ "enabled": true }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

fn put_package(app: &TestApp, platform: &str, file: &str) -> String {
    let dir = app.root.join("agent_dist").join(platform);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(file), PACKAGE_BYTES).unwrap();
    hex::encode(Sha256::digest(PACKAGE_BYTES))
}

fn detail(bytes: &[u8]) -> String {
    serde_json::from_slice::<Value>(bytes).ok().and_then(|v| v["detail"].as_str().map(str::to_string)).unwrap_or_default()
}

#[tokio::test]
async fn install_routes_need_a_session_while_the_agents_are_off() {
    let app = app("install-off").await;
    put_package(&app, "linux-x86_64", "omnia-agent");
    for uri in ["/api/endpoint/install/linux.sh", "/api/endpoint/install/package/linux-x86_64", "/api/endpoint/install/package/linux-x86_64/sha256"] {
        let (status, _, _) = device(&app, "10.99.0.60:50000", "GET", uri, "omnia.lan:8000").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
    }
    // with a session the handler refuses too
    let (status, body) = admin(&app, "Administrator", "GET", "/api/endpoint/install/linux.sh", None).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::SERVICE_UNAVAILABLE, Some("endpoint_agents_disabled")));
}

#[tokio::test]
async fn a_missing_package_is_a_clear_404() {
    let app = app("install-missing").await;
    enable(&app).await;
    for uri in ["/api/endpoint/install/linux.sh", "/api/endpoint/install/windows.ps1", "/api/endpoint/install/package/windows-x86_64", "/api/endpoint/install/package/windows-x86_64/sha256"] {
        let (status, bytes, _) = device(&app, "10.99.0.61:50000", "GET", uri, "omnia.lan:8000").await;
        assert_eq!((status, detail(&bytes)), (StatusCode::NOT_FOUND, "agent_package_not_available".to_string()), "{uri}");
    }
    let (status, body) = admin(&app, "Administrator", "GET", "/api/endpoint/agents/install-packages", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["packages"].as_array().unwrap().iter().all(|p| p["available"] == json!(false) && p["sha256"].is_null()), "{body}");
}

#[tokio::test]
async fn scripts_carry_the_url_key_and_hash_but_no_code() {
    let app = app("install-scripts").await;
    enable(&app).await;
    let linux_sha = put_package(&app, "linux-x86_64", "omnia-agent");
    let windows_sha = put_package(&app, "windows-x86_64", "omnia-agent.exe");
    let (_, key) = admin(&app, "Administrator", "GET", "/api/endpoint/signing-key", None).await;
    let key = key["public_key"].as_str().unwrap().to_string();
    // a code exists, it must not leak into any served file
    let (_, code) = admin(&app, "Administrator", "POST", "/api/endpoint/agents/enrolment-codes", Some(json!({ "os": "linux" }))).await;
    let code = endpoint_agents::normalize_code(code["code"].as_str().unwrap());

    let (status, bytes, content_type) = device(&app, "10.99.0.62:50000", "GET", "/api/endpoint/install/linux.sh", "192.168.50.2:8000").await;
    assert_eq!(status, StatusCode::OK);
    assert!(content_type.unwrap().starts_with("text/x-shellscript"));
    let script = String::from_utf8(bytes).unwrap();
    assert!(script.starts_with("#!/bin/sh"));
    assert!(script.contains("OMNIA_URL='http://192.168.50.2:8000'"));
    assert!(script.contains(&format!("PUBLIC_KEY='{key}'")));
    assert!(script.contains(&format!("EXPECTED_SHA256='{linux_sha}'")));
    assert!(!script.contains("@@") && !script.to_uppercase().replace('-', "").contains(&code));

    let (status, bytes, _) = device(&app, "10.99.0.62:50000", "GET", "/api/endpoint/install/windows.ps1", "omnia.lan:8000").await;
    assert_eq!(status, StatusCode::OK);
    let script = String::from_utf8(bytes).unwrap();
    assert!(script.is_ascii(), "Windows PowerShell 5.1 reads it without a BOM");
    assert!(script.contains("$OmniaUrl = 'http://omnia.lan:8000'"));
    assert!(script.contains(&format!("$ExpectedSha256 = '{windows_sha}'")));
    assert!(!script.contains("@@"));
    // A re-install on a Windows test PC: /inheritance:r with /T left the earlier agent's files with no
    // permission at all (agent.token "access denied"); the folder alone is set, the files are reset
    let icacls: Vec<&str> = script.lines().filter(|l| l.contains("icacls.exe")).collect();
    assert!(icacls.iter().all(|l| !(l.contains("/inheritance:r") && l.contains("'/T'"))), "{icacls:?}");
    assert!(icacls.iter().any(|l| l.contains("'*'), '/reset', '/T'")), "{icacls:?}");
    // and a file the old script left with no entry at all (owned by SYSTEM) is taken back first
    assert!(script.contains("Invoke-Quiet takeown.exe @('/F', $f.FullName, '/A')"), "unreadable leftovers are repaired");

    // a Host that could break out of the quotes is refused, not put in a script
    let (status, bytes, _) = device(&app, "10.99.0.62:50000", "GET", "/api/endpoint/install/linux.sh", "x';id;'").await;
    assert_eq!((status, detail(&bytes)), (StatusCode::BAD_REQUEST, "invalid_host".to_string()));
}

#[tokio::test]
async fn packages_and_hashes_are_served_as_files() {
    let app = app("install-package").await;
    enable(&app).await;
    let sha = put_package(&app, "windows-x86_64", "omnia-agent.exe");
    let (status, bytes, content_type) = device(&app, "10.99.0.63:50000", "GET", "/api/endpoint/install/package/windows-x86_64", "omnia.lan").await;
    assert_eq!((status, content_type.as_deref()), (StatusCode::OK, Some("application/octet-stream")));
    assert_eq!(bytes, PACKAGE_BYTES);
    let (status, bytes, _) = device(&app, "10.99.0.63:50000", "GET", "/api/endpoint/install/package/windows-x86_64/sha256", "omnia.lan").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(String::from_utf8(bytes).unwrap(), format!("{sha}  omnia-agent.exe\n"));
    // unknown platforms and other methods are not public
    let (status, _, _) = device(&app, "10.99.0.63:50000", "GET", "/api/endpoint/install/package/..%2F..%2Fdata", "omnia.lan").await;
    assert_ne!(status, StatusCode::OK);
    let (status, _, _) = device(&app, "10.99.0.63:50000", "POST", "/api/endpoint/install/linux.sh", "omnia.lan").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, body) = admin(&app, "Administrator", "GET", "/api/endpoint/agents/install-packages", None).await;
    assert_eq!(status, StatusCode::OK);
    let windows = body["packages"].as_array().unwrap().iter().find(|p| p["platform"] == "windows-x86_64").unwrap().clone();
    assert_eq!((windows["available"].clone(), windows["sha256"].clone(), windows["os"].clone()), (json!(true), json!(sha), json!("windows")));
    let (status, _) = admin(&app, "Manager", "GET", "/api/endpoint/agents/install-packages", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the package list is Admin only");
}

#[tokio::test]
async fn install_requests_are_rate_limited_per_address() {
    let app = app("install-rate").await;
    enable(&app).await;
    put_package(&app, "linux-x86_64", "omnia-agent");
    let mut limited = false;
    for _ in 0..25 {
        let (status, _, _) = device(&app, "10.99.0.64:50000", "GET", "/api/endpoint/install/package/linux-x86_64/sha256", "omnia.lan").await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
        assert_eq!(status, StatusCode::OK);
    }
    assert!(limited, "20 per minute and address");
    let (status, _, _) = device(&app, "10.99.0.65:50000", "GET", "/api/endpoint/install/package/linux-x86_64/sha256", "omnia.lan").await;
    assert_eq!(status, StatusCode::OK, "another device is not blocked");
}

/// Runs the served Linux script with `sh` as a fake root on a fake Linux x86_64, with only the
/// programs in `tools` on PATH (each a stub that succeeds), and returns (exit code, stderr).
fn run_linux_script(script: &str, dir: &std::path::Path, tools: &[&str], args: &[&str]) -> (Option<i32>, String) {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let stub = |name: &str, body: &str| {
        let path = bin.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    stub("id", "echo 0");
    stub("uname", "case \"$1\" in -s) echo Linux ;; -m) echo x86_64 ;; esac");
    for tool in tools {
        stub(tool, "exit 0");
    }
    std::os::unix::fs::symlink(which("tr"), bin.join("tr")).unwrap();
    std::fs::write(dir.join("linux.sh"), script).unwrap();
    let out = std::process::Command::new(which("sh")).arg(dir.join("linux.sh")).args(args).arg("ABCD-1234").env_clear().env("PATH", &bin).output().unwrap();
    (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn which(name: &str) -> std::path::PathBuf {
    ["/usr/bin", "/bin"].iter().map(|d| std::path::Path::new(d).join(name)).find(|p| p.is_file()).unwrap()
}

#[tokio::test]
async fn the_linux_script_installs_a_systemd_or_openrc_service_and_stops_without_either() {
    let app = app("install-init").await;
    enable(&app).await;
    put_package(&app, "linux-x86_64", "omnia-agent");
    let (status, bytes, _) = device(&app, "10.99.0.66:50000", "GET", "/api/endpoint/install/linux.sh", "omnia.lan:8000").await;
    assert_eq!(status, StatusCode::OK);
    let script = String::from_utf8(bytes).unwrap();
    // systemd only when it runs (sd_booted), else OpenRC (Alpine): its service script, supervised
    // so an agent update (exit with an error) starts again, and the variable that tells the agent
    assert!(script.contains("command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]"));
    assert!(script.contains("#!/sbin/openrc-run") && script.contains("OPENRC_SCRIPT=\"/etc/init.d/omnia-agent\""));
    assert!(script.contains("supervisor=\"supervise-daemon\"") && script.contains("command=\"/usr/local/lib/omnia-agent/omnia-agent\""));
    assert!(script.contains("export OMNIA_AGENT_INIT=openrc"), "remote.rs OPENRC_ENV");
    assert!(script.contains("rc-update add omnia-agent default") && script.contains("rc-service omnia-agent restart"));
    assert!(script.contains("rc-update del omnia-agent default"), "the removal line for OpenRC");
    // SELinux: a service started from /usr/local/lib (lib_t) may not connect to Omnia (Rocky 9 test)
    assert!(script.contains("command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled"));
    assert!(script.contains("chcon -R -t bin_t \"$BIN_DIR\""));
    assert!(script.contains("semanage fcontext -a -t bin_t '/usr/local/lib/omnia-agent(/.*)?'"));
    let syntax = std::process::Command::new(which("sh")).arg("-n").arg("/dev/stdin").stdin(std::process::Stdio::piped()).spawn().and_then(|mut child| {
        use std::io::Write;
        child.stdin.take().unwrap().write_all(script.as_bytes())?;
        child.wait()
    });
    assert!(syntax.unwrap().success(), "sh -n");

    if std::path::Path::new("/sbin/openrc-run").exists() {
        return; // the checks below assume no OpenRC on the test machine
    }
    // neither systemd nor OpenRC: one clear line, non-zero, before anything is downloaded
    let (code, stderr) = run_linux_script(&script, &app.root.join("init-none"), &[], &[]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.starts_with("Omnia agent NOT installed: no supported service manager (neither systemd nor OpenRC"), "{stderr}");
    assert!(stderr.contains("--no-service") && stderr.lines().count() == 1, "{stderr}");
    // OpenRC without its tools
    let (code, stderr) = run_linux_script(&script, &app.root.join("init-openrc-half"), &["openrc-run"], &[]);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("OpenRC found but rc-update or rc-service is missing"), "{stderr}");
    // OpenRC complete: past the service check, on to the download (stopped here: no sha256sum)
    let (code, stderr) = run_linux_script(&script, &app.root.join("init-openrc"), &["openrc-run", "rc-update", "rc-service"], &[]);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("sha256sum not found"), "{stderr}");
    // --no-service needs no service manager at all
    let (code, stderr) = run_linux_script(&script, &app.root.join("init-no-service"), &[], &["--no-service"]);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("sha256sum not found"), "{stderr}");
}

const FAKE_CA: &str = "-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n";

fn put_ca(app: &TestApp, body: &str) -> String {
    let dir = app.root.join("agent_dist");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("ca.pem"), body).unwrap();
    hex::encode(Sha256::digest(body.as_bytes()))
}

#[tokio::test]
async fn the_ca_root_is_served_only_when_present_and_agents_on() {
    let app = app("install-ca").await;
    put_ca(&app, FAKE_CA);
    let (status, _, _) = device(&app, "10.99.0.66:50000", "GET", "/api/endpoint/install/ca.pem", "omnia.lan").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "agents off: needs a session");
    enable(&app).await;
    std::fs::remove_file(app.root.join("agent_dist/ca.pem")).unwrap();
    let (status, bytes, _) = device(&app, "10.99.0.66:50000", "GET", "/api/endpoint/install/ca.pem", "omnia.lan").await;
    assert_eq!((status, detail(&bytes)), (StatusCode::NOT_FOUND, "agent_ca_not_available".to_string()));
    let (_, body) = admin(&app, "Administrator", "GET", "/api/endpoint/agents/install-packages", None).await;
    assert_eq!((body["ca"]["available"].clone(), body["ca"]["sha256"].clone()), (json!(false), Value::Null), "{body}");

    let sha = put_ca(&app, FAKE_CA);
    let (status, bytes, content_type) = device(&app, "10.99.0.66:50000", "GET", "/api/endpoint/install/ca.pem", "omnia.lan").await;
    assert_eq!((status, content_type.as_deref()), (StatusCode::OK, Some("application/x-pem-file")));
    assert_eq!(bytes, FAKE_CA.as_bytes(), "served as is: its fingerprint is the file's SHA-256");
    let (_, body) = admin(&app, "Administrator", "GET", "/api/endpoint/agents/install-packages", None).await;
    assert_eq!((body["ca"]["available"].clone(), body["ca"]["sha256"].clone()), (json!(true), json!(sha)), "{body}");

    // a file that is not exactly one PEM certificate is not served
    for junk in ["not a certificate", &format!("{FAKE_CA}{FAKE_CA}")] {
        put_ca(&app, junk);
        let (status, _, _) = device(&app, "10.99.0.67:50000", "GET", "/api/endpoint/install/ca.pem", "omnia.lan").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn scripts_carry_the_ca_fingerprint_only_when_omnia_has_one() {
    let app = app("install-ca-scripts").await;
    enable(&app).await;
    put_package(&app, "linux-x86_64", "omnia-agent");
    put_package(&app, "windows-x86_64", "omnia-agent.exe");
    let (_, bytes, _) = device(&app, "10.99.0.68:50000", "GET", "/api/endpoint/install/linux.sh", "omnia.lan").await;
    assert!(String::from_utf8(bytes).unwrap().contains("EXPECTED_CA_SHA256=''"));
    let (_, bytes, _) = device(&app, "10.99.0.68:50000", "GET", "/api/endpoint/install/windows.ps1", "omnia.lan").await;
    assert!(String::from_utf8(bytes).unwrap().contains("$ExpectedCaSha256 = ''"));

    let sha = put_ca(&app, FAKE_CA);
    let (_, bytes, _) = device(&app, "10.99.0.68:50000", "GET", "/api/endpoint/install/linux.sh", "omnia.lan").await;
    let linux = String::from_utf8(bytes).unwrap();
    assert!(linux.contains(&format!("EXPECTED_CA_SHA256='{sha}'")) && linux.contains("--cacert"));
    let (_, bytes, _) = device(&app, "10.99.0.68:50000", "GET", "/api/endpoint/install/windows.ps1", "omnia.lan").await;
    let windows = String::from_utf8(bytes).unwrap();
    assert!(windows.is_ascii() && windows.contains(&format!("$ExpectedCaSha256 = '{sha}'")) && windows.contains("[OmniaTls2]::Get("));
}

// ---- backend/deploy/agent_dist.sh --ca / --ca-from-caddy (needs sh and openssl, as on the server)

fn openssl(dir: &std::path::Path, args: &[&str]) {
    let ok = std::process::Command::new("openssl").args(args).current_dir(dir).output().unwrap();
    assert!(ok.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&ok.stderr));
}

/// A root (CA:TRUE) and a leaf signed by it (CA:FALSE), in a fresh folder.
fn make_ca(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("omnia-ca-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    openssl(&dir, &["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "root.key", "-out", "root.crt", "-days", "2", "-subj", "/CN=Test Root", "-addext", "basicConstraints=critical,CA:TRUE"]);
    openssl(&dir, &["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=leaf"]);
    std::fs::write(dir.join("leaf.ext"), "basicConstraints=CA:FALSE\n").unwrap();
    openssl(&dir, &["x509", "-req", "-in", "leaf.csr", "-CA", "root.crt", "-CAkey", "root.key", "-CAcreateserial", "-out", "leaf.crt", "-days", "2", "-extfile", "leaf.ext"]);
    dir
}

fn agent_dist(root: &std::path::Path, args: &[&str]) -> (bool, String) {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("deploy/agent_dist.sh");
    let out = std::process::Command::new("sh").arg(script).arg("--root").arg(root).args(args).output().unwrap();
    (out.status.success(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

fn have_openssl() -> bool {
    std::process::Command::new("openssl").arg("version").output().is_ok_and(|o| o.status.success())
}

#[test]
fn agent_dist_places_only_one_ca_certificate() {
    if !have_openssl() {
        eprintln!("openssl not found: agent_dist.sh --ca not tested");
        return;
    }
    let ca = make_ca("dist");
    let root = ca.join("omnia");
    let ca_pem = root.join("agent_dist/ca.pem");
    let both = ca.join("both.crt");
    std::fs::write(&both, [std::fs::read(ca.join("root.crt")).unwrap(), std::fs::read(ca.join("leaf.crt")).unwrap()].concat()).unwrap();
    std::fs::write(ca.join("junk.crt"), "hello").unwrap();
    for (bad, why) in [("leaf.crt", "not a CA"), ("both.crt", "two certificates"), ("junk.crt", "no certificate"), ("missing.crt", "missing")] {
        let (ok, out) = agent_dist(&root, &["--ca", ca.join(bad).to_str().unwrap()]);
        assert!(!ok && !ca_pem.exists(), "{why} must be refused: {out}");
    }
    let (ok, out) = agent_dist(&root, &["--ca", ca.join("root.crt").to_str().unwrap()]);
    assert!(ok, "{out}");
    let placed = std::fs::read(&ca_pem).unwrap();
    let sha = hex::encode(Sha256::digest(&placed));
    assert!(out.contains(&sha), "the fingerprint is printed: {out}");
    assert!(!root.join("agent_dist/linux-x86_64").exists(), "--ca alone copies no package");
    assert_eq!(omnia_backend_rust::agent_install::ca_info(&root).map(|(_, s)| s), Some(sha));
    let _ = std::fs::remove_dir_all(&ca);
}

#[tokio::test]
async fn agent_dist_takes_the_root_from_a_caddy_admin_api_on_loopback_only() {
    if !have_openssl() {
        eprintln!("openssl not found: agent_dist.sh --ca-from-caddy not tested");
        return;
    }
    let ca = make_ca("caddy");
    let root = ca.join("omnia");
    let pem = std::fs::read_to_string(ca.join("root.crt")).unwrap();
    let leaf = std::fs::read_to_string(ca.join("leaf.crt")).unwrap();
    // a stub of Caddy's admin API: GET /pki/ca/local, JSON with the PEM escaped
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let reply = json!({ "id": "local", "name": "Caddy Local Authority", "root_certificate": pem, "intermediate_certificate": leaf }).to_string();
    let server = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let ok = String::from_utf8_lossy(&buf[..n]).starts_with("GET /pki/ca/local ");
            let body = if ok { reply.clone() } else { "{}".to_string() };
            let status = if ok { "200 OK" } else { "404 Not Found" };
            let _ = sock.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
        }
    });
    let url = format!("http://127.0.0.1:{port}");
    let (ok, out) = tokio::task::spawn_blocking({
        let root = root.clone();
        move || agent_dist(&root, &["--ca-from-caddy", &url])
    })
    .await
    .unwrap();
    assert!(ok, "{out}");
    let placed = std::fs::read_to_string(root.join("agent_dist/ca.pem")).unwrap();
    assert_eq!(placed.trim(), pem.trim(), "the root, not the intermediate");
    for bad in ["http://192.168.1.1:2019", "http://evil.example:2019", "https://127.0.0.1:2019", "http://127.0.0.1.evil:2019"] {
        let root = ca.join("other");
        let (ok, out) = agent_dist(&root, &["--ca-from-caddy", bad]);
        assert!(!ok && !root.join("agent_dist/ca.pem").exists(), "{bad}: {out}");
    }
    server.abort();
    let _ = std::fs::remove_dir_all(&ca);
}
