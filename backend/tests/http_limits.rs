// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Slow-request and upload limits on a real socket (session 9, anti-Slowloris):
//! trickled headers and stalled bodies are cut within the timeout while a normal client
//! keeps working, and an oversize upload gets a 413 without the server holding it in RAM.

mod common;

use common::TestApp;
use omnia_backend_rust::http_limits::{self, Limits, Reporter};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const HEADER_TIMEOUT: Duration = Duration::from_secs(2);
const BODY_IDLE: Duration = Duration::from_secs(2);
/// Scheduling slack on a loaded build machine.
const SLACK: Duration = Duration::from_secs(3);

struct Server {
    addr: SocketAddr,
    app: TestApp,
    _stop: tokio::sync::oneshot::Sender<()>,
}

async fn start(name: &str) -> Server {
    // the lowest backup cap the Admin can set (64 MB), so the streamed test stays quick
    std::env::set_var("OMNIA_BACKUP_UPLOAD_MAX_MB", "64");
    let app = TestApp::new(name).await;
    let limits = Limits { header_read_timeout: HEADER_TIMEOUT, body_idle_timeout: BODY_IDLE, ..Limits::default() };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let reporter = Reporter::new(app.ctx.audit.clone());
    tokio::spawn(http_limits::serve(listener, app.router.clone(), limits, reporter, async move {
        let _ = stopped.await;
    }));
    Server { addr, app, _stop: stop }
}

/// Reads until the server closes the connection; returns what it sent.
async fn read_to_close(stream: &mut (impl AsyncReadExt + Unpin)) -> String {
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => seen.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&seen).into_owned()
}

/// A complete request on a fresh connection; returns the status line.
async fn normal_request(addr: SocketAddr) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /api/auth/session HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), read_to_close(&mut stream)).await.expect("normal client answered in time");
    reply.lines().next().unwrap_or_default().to_string()
}

fn audit_log(server: &Server) -> String {
    std::fs::read_to_string(server.app.root.join("logs/security_audit.log")).unwrap_or_default()
}

#[tokio::test]
async fn trickled_headers_are_cut_and_a_normal_client_is_served_meanwhile() {
    let server = start("slow-headers").await;
    let stream = TcpStream::connect(server.addr).await.unwrap();
    let (mut reader, mut writer) = stream.into_split();
    let started = Instant::now();
    // one byte every 200 ms: the head never completes
    let trickle = tokio::spawn(async move {
        let head = b"GET /api/auth/session HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Padding: ";
        for byte in head.iter().chain(std::iter::repeat(&b'a')) {
            if writer.write_all(&[*byte]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(normal_request(server.addr).await.starts_with("HTTP/1.1 401"), "normal client unaffected");

    let closed = tokio::time::timeout(HEADER_TIMEOUT + SLACK, read_to_close(&mut reader)).await;
    assert!(closed.is_ok(), "slow client still connected after {:?}", started.elapsed());
    assert!(started.elapsed() >= HEADER_TIMEOUT - Duration::from_millis(300), "closed too early: {:?}", started.elapsed());
    trickle.abort();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(audit_log(&server).contains("[SLOW_REQUEST_HEADERS] IP=127.0.0.1"), "{}", audit_log(&server));
}

#[tokio::test]
async fn a_silent_connection_is_closed() {
    let server = start("silent-connection").await;
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    let started = Instant::now();
    let closed = tokio::time::timeout(HEADER_TIMEOUT + SLACK, read_to_close(&mut stream)).await;
    assert!(closed.is_ok(), "an idle connection is not kept forever");
    assert!(started.elapsed() >= HEADER_TIMEOUT - Duration::from_millis(300));

    // a keep-alive connection left idle after its answer: closed too, but not an attack
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    stream.write_all(b"GET /api/auth/session HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await.unwrap();
    let reply = tokio::time::timeout(HEADER_TIMEOUT + SLACK, read_to_close(&mut stream)).await.expect("idle keep-alive closed");
    assert!(reply.starts_with("HTTP/1.1 401"), "{reply}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!audit_log(&server).contains("SLOW_REQUEST_HEADERS"), "{}", audit_log(&server));
}

#[tokio::test]
async fn a_stalled_body_is_cut_after_the_idle_timeout() {
    let server = start("slow-body").await;
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    let head = "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n";
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(br#"{"username""#).await.unwrap();
    let started = Instant::now();
    let reply = tokio::time::timeout(BODY_IDLE + SLACK, read_to_close(&mut stream)).await.expect("stalled body cut in time");
    assert!(started.elapsed() >= BODY_IDLE - Duration::from_millis(300), "cut too early: {:?}", started.elapsed());
    assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
    assert!(audit_log(&server).contains("[SLOW_REQUEST_BODY] IP=127.0.0.1"), "{}", audit_log(&server));
    assert!(normal_request(server.addr).await.starts_with("HTTP/1.1 401"));
}

async fn admin_token(server: &Server) -> String {
    sqlx::query("INSERT OR IGNORE INTO users (username, password, role) VALUES ('admin', 'x', 'Administrator')")
        .execute(&server.app.pool).await.unwrap();
    omnia_backend_rust::sessions::create(&server.app.pool, "admin", "Administrator", "127.0.0.1").await.unwrap()
}

#[tokio::test]
async fn an_oversize_declared_upload_is_refused_before_the_body() {
    let server = start("oversize-declared").await;
    let token = admin_token(&server).await;
    for path in ["/api/system/backup/upload", "/api/security/scan-uploaded-files"] {
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        // 8 GiB announced, not one body byte sent: the answer must come anyway
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: omnia_session={token}\r\nOrigin: http://127.0.0.1\r\nContent-Type: multipart/form-data; boundary=x\r\nContent-Length: 8589934592\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), read_to_close(&mut stream)).await.expect("413 without the body");
        assert!(reply.starts_with("HTTP/1.1 413"), "{path}: {reply}");
        assert!(reply.contains("upload_too_large"), "{reply}");
    }
    let log = audit_log(&server);
    assert!(log.contains("[UPLOAD_TOO_LARGE] IP=127.0.0.1 | /api/system/backup/upload: declared 8589934592 bytes"), "{log}");
}

fn rss_bytes() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
    let pages: u64 = statm.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(0);
    pages * 4096
}

/// A chunked upload (no Content-Length) that grows past the cap is cut while streaming:
/// 413, nothing left in the backup folder, and the server's memory does not follow the body.
#[tokio::test]
async fn an_oversize_streamed_upload_is_cut_without_a_ram_spike() {
    let server = start("oversize-streamed").await;
    let token = admin_token(&server).await;
    let cap = http_limits::backup_upload_limit();
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    let head = format!(
        "POST /api/system/backup/upload HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: omnia_session={token}\r\nOrigin: http://127.0.0.1\r\nContent-Type: multipart/form-data; boundary=XyZ\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let part = b"--XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big.sql\"\r\nContent-Type: application/octet-stream\r\n\r\n";
    let (mut reader, mut writer) = stream.into_split();
    let before = rss_bytes();
    let sender = tokio::spawn(async move {
        let send_chunk = |data: Vec<u8>| {
            let mut framed = format!("{:x}\r\n", data.len()).into_bytes();
            framed.extend_from_slice(&data);
            framed.extend_from_slice(b"\r\n");
            framed
        };
        if writer.write_all(&send_chunk(part.to_vec())).await.is_err() {
            return 0u64;
        }
        let block = vec![b'-'; 1024 * 1024];
        let mut sent = 0u64;
        // up to the cap plus 8 MB: the server must stop it on the way
        while sent < cap + 8 * 1024 * 1024 {
            if writer.write_all(&send_chunk(block.clone())).await.is_err() {
                break;
            }
            sent += block.len() as u64;
        }
        sent
    });
    let reply = tokio::time::timeout(Duration::from_secs(120), read_to_close(&mut reader)).await.expect("answer to the streamed upload");
    let peak_growth = rss_bytes().saturating_sub(before);
    sender.abort();
    assert!(reply.starts_with("HTTP/1.1 413"), "{reply}");
    assert!(peak_growth < 64 * 1024 * 1024, "RSS grew by {peak_growth} bytes for a {cap}-byte upload");
    let backups = server.app.root.join("data/backups");
    let leftovers: Vec<_> = std::fs::read_dir(&backups).map(|d| d.flatten().map(|e| e.file_name()).collect()).unwrap_or_default();
    assert!(leftovers.is_empty(), "partial upload left behind: {leftovers:?}");
    assert!(audit_log(&server).contains("[UPLOAD_TOO_LARGE] IP=127.0.0.1 | /api/system/backup/upload: body over the limit"));
}

/// A real-sized backup (a few MB, like the live database) still goes through.
#[tokio::test]
async fn a_normal_backup_upload_still_works() {
    let server = start("normal-upload").await;
    let token = admin_token(&server).await;
    let mut sql = String::new();
    while sql.len() < 4 * 1024 * 1024 {
        sql.push_str("INSERT INTO t VALUES ('padding padding padding padding padding');\n");
    }
    let mut body = b"--XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"real.sql\"\r\nContent-Type: application/sql\r\n\r\n".to_vec();
    body.extend_from_slice(b"CREATE TABLE t (v TEXT);\n");
    body.extend_from_slice(sql.as_bytes());
    body.extend_from_slice(b"\r\n--XyZ--\r\n");
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    let head = format!(
        "POST /api/system/backup/upload HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: omnia_session={token}\r\nOrigin: http://127.0.0.1\r\nContent-Type: multipart/form-data; boundary=XyZ\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(30), read_to_close(&mut stream)).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
}
