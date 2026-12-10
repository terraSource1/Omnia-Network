// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19f part C: the read API of the server inventory. A Debian SSH host and an agent are
//! filled from the parser fixtures (no SSH, no network), checked against a small local test list,
//! then read back: counts, paged packages with a search, ports with an invisible process,
//! connections, security updates, findings with the "possible false positive" flag; levels,
//! unknown kinds and hosts, and an empty database that the reads do not change.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::host_inventory::{db, parse};
use omnia_backend_rust::vuln::{host_check, store, Caps};
use serde_json::Value;
use tower::ServiceExt;

const OS: &str = include_str!("../fixtures/host_inventory/os_release_debian12.txt");
const DPKG: &str = include_str!("../fixtures/host_inventory/dpkg_debian12.txt");
const SS_LISTEN: &str = include_str!("../fixtures/host_inventory/ss_listen.txt");
const SS_ESTAB: &str = include_str!("../fixtures/host_inventory/ss_established.txt");
const APT: &str = include_str!("../fixtures/host_inventory/apt_upgrade_debian12.txt");

async fn get(app: &TestApp, role: &str, uri: &str) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, &format!("user-{}", role.replace(' ', "-")), role).await;
    let request = Request::builder().uri(uri).header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

/// Stores one snapshot the way part A does after a collection (parsers of part C).
async fn store_snapshot(app: &TestApp, kind: &str, id: i64, packages: bool) {
    let os = parse::os_release(OS);
    sqlx::query("INSERT INTO host_inventory_meta (source_kind, source_id, hostname, os_id, os_version, os_name, collected_at) VALUES (?, ?, 'web1', ?, ?, ?, '2026-11-11T10:00:00Z')")
        .bind(kind)
        .bind(id)
        .bind(&os.id)
        .bind(&os.version_id)
        .bind(&os.name)
        .execute(&app.pool)
        .await
        .unwrap();
    if packages {
        for p in parse::packages(DPKG, "dpkg", 3000).items {
            sqlx::query("INSERT INTO host_packages (source_kind, source_id, name, version, kind) VALUES (?, ?, ?, ?, ?)")
                .bind(kind)
                .bind(id)
                .bind(&p.name)
                .bind(&p.version)
                .bind(&p.kind)
                .execute(&app.pool)
                .await
                .unwrap();
        }
    }
    for p in parse::listening(SS_LISTEN, 500).items {
        sqlx::query("INSERT INTO host_ports (source_kind, source_id, proto, addr, port, process, pid) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(kind)
            .bind(id)
            .bind(&p.proto)
            .bind(&p.addr)
            .bind(p.port)
            .bind(&p.process)
            .bind(p.pid)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    for c in parse::established(SS_ESTAB, 2000).items {
        sqlx::query(
            "INSERT INTO host_connections (source_kind, source_id, proto, local_addr, local_port, remote_addr, remote_port, state, process, pid) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(kind)
        .bind(id)
        .bind(&c.proto)
        .bind(&c.local_addr)
        .bind(c.local_port)
        .bind(&c.remote_addr)
        .bind(c.remote_port)
        .bind(&c.state)
        .bind(&c.process)
        .bind(c.pid)
        .execute(&app.pool)
        .await
        .unwrap();
    }
    for u in parse::apt_security_updates(APT, 1000).items {
        sqlx::query("INSERT INTO host_security_updates (source_kind, source_id, package, installed, available, origin) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(kind)
            .bind(id)
            .bind(&u.package)
            .bind(&u.installed)
            .bind(&u.available)
            .bind(&u.origin)
            .execute(&app.pool)
            .await
            .unwrap();
    }
}

/// A local test list: OpenSSH below 9.3p2 (KEV), Apache below 2.4.60 (fixed in Debian's 2.4.62),
/// libxml2 (never matched: not on the curated list).
async fn test_list(app: &TestApp) {
    store::ensure_tables(&app.pool).await.unwrap();
    for (cve, severity, vendor, product, end_excl) in [
        ("CVE-2099-1001", "CRITICAL", "openbsd", "openssh", "9.3p2"),
        ("CVE-2099-1002", "HIGH", "apache", "http_server", "2.4.60"),
        ("CVE-2099-1003", "HIGH", "xmlsoft", "libxml2", "9.9"),
    ] {
        sqlx::query("INSERT INTO vuln_cves (id, severity, cvss, summary, source) VALUES (?, ?, 9.0, '<b>test</b>', 'nvd')").bind(cve).bind(severity).execute(&app.pool).await.unwrap();
        sqlx::query("INSERT INTO vuln_affected (cve_id, source, part, vendor, product, end_excl) VALUES (?, 'nvd', 'a', ?, ?, ?)")
            .bind(cve)
            .bind(vendor)
            .bind(product)
            .bind(end_excl)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    sqlx::query("INSERT INTO vuln_kev (cve_id) VALUES ('CVE-2099-1001')").execute(&app.pool).await.unwrap();
}

#[tokio::test]
async fn an_empty_database_lists_nothing_and_creates_nothing() {
    let app = TestApp::new("host-inventory-empty").await;
    let (status, body) = get(&app, "IT Manager", "/api/host-inventory/hosts").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((body["total"].as_i64(), body["hosts"].as_array().map(Vec::len)), (Some(0), Some(0)));
    let (status, body) = get(&app, "IT Manager", "/api/host-inventory/hosts/ssh/1").await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")));
    assert!(!db::schema_present(&app.pool).await.unwrap(), "a read never creates the inventory tables");
}

#[tokio::test]
async fn levels_kinds_and_missing_hosts() {
    let app = TestApp::new("host-inventory-levels").await;
    db::ensure_schema(&app.pool).await.unwrap();
    // what Omnia reads from the servers maps their weak points: Administrator and IT Manager only
    for role in ["Viewer", "Worker", "Manager"] {
        for uri in ["/api/host-inventory/hosts", "/api/host-inventory/hosts/ssh/1"] {
            let (status, _) = get(&app, role, uri).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{role} {uri}");
        }
    }
    let (status, _) = get(&app, "Administrator", "/api/host-inventory/hosts").await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = get(&app, "IT Manager", "/api/host-inventory/hosts/winrm/1").await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("bad_kind")));
    let (status, _) = get(&app, "IT Manager", "/api/host-inventory/hosts/ssh/abc").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, body) = get(&app, "IT Manager", "/api/host-inventory/hosts/agent/42").await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")));
    // a host that exists but was never collected
    sqlx::query("INSERT INTO ssh_hosts (name, address, port, username, created_at, created_by) VALUES ('new', '10.0.0.9', 22, 'omnia', 't', 'admin')")
        .execute(&app.pool)
        .await
        .unwrap();
    let (status, body) = get(&app, "IT Manager", "/api/host-inventory/hosts/ssh/1").await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")));
    let (_, list) = get(&app, "IT Manager", "/api/host-inventory/hosts").await;
    assert_eq!((list["total"].as_i64(), list["hosts"][0]["collected_at"].is_null(), list["hosts"][0]["packages"].as_i64()), (Some(1), true, Some(0)));
}

#[tokio::test]
async fn an_ssh_host_and_an_agent_read_back() {
    let app = TestApp::new("host-inventory-read").await;
    db::ensure_schema(&app.pool).await.unwrap();
    test_list(&app).await;
    let ssh = sqlx::query(
        "INSERT INTO ssh_hosts (name, address, port, username, auth, password_sealed, created_at, created_by, last_collected_at) \
         VALUES ('Web <1>', '10.20.0.5', 22, 'omnia', 'password', 'SEALED-SECRET', 't', 'admin', '2026-11-11T10:00:00Z')",
    )
    .execute(&app.pool)
    .await
    .unwrap()
    .last_insert_rowid();
    store_snapshot(&app, "ssh", ssh, true).await;
    host_check::check_ssh_host(&app.pool, &Caps::new(false), ssh).await.unwrap();
    omnia_backend_rust::endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    let agent = sqlx::query("INSERT INTO endpoint_agents (hostname, os, token_hash, enrolled_at, last_seen) VALUES ('srv-agent', 'linux', 'h', 0, 1)")
        .execute(&app.pool)
        .await
        .unwrap()
        .last_insert_rowid();
    sqlx::query("INSERT INTO endpoint_software (agent_id, name, version, kind) VALUES (?, 'nginx', '1.22.1-9', 'dpkg')").bind(agent).execute(&app.pool).await.unwrap();
    store_snapshot(&app, "agent", agent, false).await;

    let (status, list) = get(&app, "IT Manager", "/api/host-inventory/hosts").await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["total"], 2);
    let host = &list["hosts"][0];
    assert_eq!((host["kind"].as_str(), host["name"].as_str(), host["address"].as_str()), (Some("ssh"), Some("Web <1>"), Some("10.20.0.5")));
    assert!(host.get("password_sealed").is_none() && !list.to_string().contains("SEALED-SECRET"), "no secret is ever returned");
    assert_eq!((host["os_name"].as_str(), host["os_id"].as_str()), (Some("Debian GNU/Linux 12 (bookworm)"), Some("debian")));
    let counts = host;
    assert_eq!(
        (counts["packages"].as_i64(), counts["ports"].as_i64(), counts["connections"].as_i64(), counts["security_updates"].as_i64()),
        (Some(18), Some(12), Some(6), Some(3))
    );
    assert_eq!((counts["findings"].as_i64(), counts["kev"].as_i64(), counts["possible_false_positives"].as_i64()), (Some(1), Some(1), Some(1)));
    let other = &list["hosts"][1];
    assert_eq!((other["kind"].as_str(), other["name"].as_str(), other["packages"].as_i64()), (Some("agent"), Some("srv-agent"), Some(1)));
    assert!(other["last_error"].is_null());

    let uri = format!("/api/host-inventory/hosts/ssh/{ssh}");
    let (status, detail) = get(&app, "IT Manager", &uri).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!((detail["packages"]["total"].as_i64(), detail["packages"]["per_page"].as_i64()), (Some(18), Some(100)));
    assert_eq!((detail["name"].as_str(), detail["meta"]["os_id"].as_str()), (Some("Web <1>"), Some("debian")));
    let findings = detail["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "Apache 2.4.62 is past the range; libxml2 is not on the list");
    assert_eq!((findings[0]["cve_id"].as_str(), findings[0]["version"].as_str()), (Some("CVE-2099-1001"), Some("9.2p1")));
    assert_eq!((findings[0]["kev"].as_bool(), findings[0]["distro_may_have_patched"].as_bool()), (Some(true), Some(true)));
    assert_eq!((detail["vuln"]["security_updates"].as_i64(), detail["vuln"]["findings"].as_i64()), (Some(3), Some(1)));
    let invisible = detail["ports"].as_array().unwrap().iter().find(|p| p["port"] == 161).unwrap();
    assert!(invisible["process"].is_null() && invisible["pid"].is_null(), "a process the account could not see is null");
    let ssh_port = detail["ports"].as_array().unwrap().iter().find(|p| p["port"] == 22).unwrap();
    assert_eq!((ssh_port["process"].as_str(), ssh_port["pid"].as_i64()), (Some("sshd"), Some(902)));
    assert_eq!(detail["connections"].as_array().map(Vec::len), Some(6));
    assert_eq!(detail["connections"][0]["state"], "ESTAB");
    let update = &detail["security_updates"][1];
    assert_eq!((update["package"].as_str(), update["origin"].as_str()), (Some("openssh-server"), Some("Debian-Security:12/stable-security")));
    assert_eq!(detail["host"]["last_collected_at"], "2026-11-11T10:00:00Z");

    // search (LIKE wildcards are literal) and pages
    let (_, found) = get(&app, "IT Manager", &format!("{uri}?q=ssl")).await;
    let names: Vec<&str> = found["packages"]["items"].as_array().unwrap().iter().filter_map(|p| p["name"].as_str()).collect();
    assert_eq!(names, ["libssl3", "openssl"]);
    let (_, none) = get(&app, "IT Manager", &format!("{uri}?q=%25")).await;
    assert_eq!(none["packages"]["total"], 0);
    let (_, page2) = get(&app, "IT Manager", &format!("{uri}?page=2&limit=10")).await;
    assert_eq!((page2["packages"]["page"].as_i64(), page2["packages"]["items"].as_array().map(Vec::len)), (Some(2), Some(8)));
    let (_, bad) = get(&app, "IT Manager", &format!("{uri}?page=0&limit=5000")).await;
    assert_eq!((bad["packages"]["page"].as_i64(), bad["packages"]["per_page"].as_i64()), (Some(1), Some(100)), "a bad page reads page 1, at most 100 rows");

    // the agent: its software list is its packages, the same lists otherwise
    let (status, detail) = get(&app, "IT Manager", &format!("/api/host-inventory/hosts/agent/{agent}")).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["packages"]["items"][0]["name"], "nginx");
    assert_eq!((detail["ports"].as_array().map(Vec::len), detail["name"].as_str()), (Some(12), Some("srv-agent")));

    // the vulnerability view lists the SSH host with its flag and security updates
    for role in ["Viewer", "Worker", "Manager"] {
        for uri in ["/api/vuln/assets".to_string(), format!("/api/vuln/assets/ssh/{ssh}")] {
            let (status, _) = get(&app, role, &uri).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{role} {uri}: the vulnerabilities are Admin only");
        }
    }
    let (status, assets) = get(&app, "IT Manager", "/api/vuln/assets").await;
    assert_eq!(status, StatusCode::OK, "{assets}");
    let row = assets["assets"].as_array().unwrap().iter().find(|a| a["kind"] == "ssh").unwrap();
    assert_eq!(row["security_updates"], 3);
    let (status, vuln) = get(&app, "IT Manager", &format!("/api/vuln/assets/ssh/{ssh}")).await;
    assert_eq!(status, StatusCode::OK, "{vuln}");
    assert_eq!(vuln["findings"][0]["distro_may_have_patched"], true);
}
