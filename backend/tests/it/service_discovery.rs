// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20b-conn, part D: the services found on a server (`service_discovery`), from what an
//! Omnia agent reported, from an SSH host's stored inventory and from the network scan banner;
//! "already monitored" after the one-click add (`POST /api/service-checks`) and the access levels.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::endpoint_agents::{self, TOKEN_HEADER};
use serde_json::{json, Value};
use tower::ServiceExt;

async fn call(app: &TestApp, role: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, &format!("user-{role}"), role).await;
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

async fn enrolled(app: &TestApp, hostname: &str) -> (i64, String) {
    let (status, _) = call(app, "Administrator", "PUT", "/api/endpoint/settings", Some(json!({ "enabled": true }))).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = call(app, "Administrator", "POST", "/api/endpoint/agents/enrolment-codes", Some(json!({ "os": "linux" }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let enrol = json!({ "code": body["code"], "hostname": hostname, "os": "linux", "version": "0.2.0" });
    let request = Request::builder().method("POST").uri("/api/endpoint/enrol").header("content-type", "application/json");
    let response = app.from("10.99.0.60:50000").oneshot(request.body(Body::from(enrol.to_string())).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    (body["agent_id"].as_i64().unwrap(), body["token"].as_str().unwrap().to_string())
}

async fn report(app: &TestApp, token: &str, ports: Value) {
    let request = Request::builder().method("POST").uri("/api/endpoint/network").header("content-type", "application/json").header(TOKEN_HEADER, token);
    let body = json!({ "ports": ports, "connections": [] });
    let response = app.from("10.99.0.60:50000").oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

fn service<'a>(host: &'a Value, id: &str) -> &'a Value {
    host["services"].as_array().unwrap().iter().find(|s| s["service"] == id).unwrap_or_else(|| panic!("{id} not in {host}"))
}

#[tokio::test]
async fn an_agent_server_gets_proposals_and_shows_them_monitored_after_the_add() {
    let app = TestApp::new("service-discovery-agent").await;
    endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    let (id, token) = enrolled(&app, "web-1").await;
    report(
        &app,
        &token,
        json!([
            { "proto": "tcp", "addr": "0.0.0.0", "port": 443, "process": "nginx" },
            { "proto": "tcp6", "addr": "::", "port": 443, "process": "nginx" },
            { "proto": "tcp", "addr": "0.0.0.0", "port": 5432, "process": "postgres" },
            { "proto": "tcp", "addr": "127.0.0.1", "port": 6379, "process": "redis-server" },
            { "proto": "tcp", "addr": "0.0.0.0", "port": 9999, "process": "<b>x</b>" },
        ]),
    )
    .await;

    let uri = format!("/api/host-inventory/hosts/agent/{id}/services");
    let (status, host) = call(&app, "IT Manager", "GET", &uri, None).await;
    assert_eq!(status, StatusCode::OK, "{host}");
    assert_eq!((host["name"].as_str(), host["address"].as_str(), host["exposed"].as_i64()), (Some("web-1"), Some("10.99.0.60"), Some(0)));
    let found: Vec<&str> = host["services"].as_array().unwrap().iter().map(|s| s["service"].as_str().unwrap()).collect();
    assert_eq!(found, vec!["nginx", "postgresql", "redis"], "an unknown process is nothing");
    let nginx = service(&host, "nginx");
    let checks: Vec<(&str, &str)> = nginx["proposals"].as_array().unwrap().iter().map(|p| (p["check"]["kind"].as_str().unwrap(), p["check"]["host"].as_str().unwrap())).collect();
    assert_eq!(checks, vec![("https", "10.99.0.60"), ("tls", "10.99.0.60")]);
    assert_eq!(service(&host, "postgresql")["proposals"][0]["check"]["kind"], "tcp", "a database on a private address gets a TCP check");
    assert_eq!(service(&host, "redis")["note"], "local_only");

    // the one-click add is the ordinary create of a service check, Admin only
    let proposal = nginx["proposals"][0]["check"].clone();
    let (status, _) = call(&app, "Worker", "POST", "/api/service-checks", Some(proposal.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, created) = call(&app, "Administrator", "POST", "/api/service-checks", Some(proposal)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let (_, host) = call(&app, "IT Manager", "GET", &uri, None).await;
    let nginx = service(&host, "nginx");
    assert_eq!(nginx["proposals"][0]["monitored_by"], created["check"]["id"]);
    assert!(nginx["proposals"][1]["monitored_by"].is_null(), "the certificate check is still to add");
    assert_eq!(nginx["monitored"], false);

    // Admin like the inventory detail; unknown kind and host refused
    for role in ["Viewer", "Worker", "Manager"] {
        let (status, _) = call(&app, role, "GET", &uri, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role}");
    }
    let (status, _) = call(&app, "IT Manager", "GET", "/api/host-inventory/hosts/node/1/services", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(&app, "IT Manager", "GET", "/api/host-inventory/hosts/ssh/999/services", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_list_holds_ssh_servers_agents_and_scanned_web_servers() {
    let app = TestApp::new("service-discovery-list").await;
    let (status, empty) = call(&app, "IT Manager", "GET", "/api/servers/services", None).await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty, json!({ "hosts": [], "truncated": false }), "nothing stored yet, no table created");

    omnia_backend_rust::host_inventory::db::ensure_schema(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO ssh_hosts (name, address, username, created_at, created_by) VALUES ('vps', '203.0.113.10', 'omnia', 't', 'admin')").execute(&app.pool).await.unwrap();
    for (proto, addr, port, process) in [("tcp", "0.0.0.0", 22, Some("sshd")), ("tcp", "0.0.0.0", 3306, None), ("udp", "0.0.0.0", 51820, None)] {
        sqlx::query("INSERT INTO host_ports (source_kind, source_id, proto, addr, port, process) VALUES ('ssh', 1, ?, ?, ?, ?)")
            .bind(proto)
            .bind(addr)
            .bind(port)
            .bind(process)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    for name in ["mariadb-server", "wireguard-tools", "docker-compose-plugin"] {
        sqlx::query("INSERT INTO host_packages (source_kind, source_id, name, version, kind) VALUES ('ssh', 1, ?, '1', 'dpkg')").bind(name).execute(&app.pool).await.unwrap();
    }
    omnia_backend_rust::iot::db::ensure_schema(&app.pool).await.unwrap();
    for (mac, ip, source, key, value) in [
        ("aa:bb:cc:00:00:01", "192.168.1.20", "http", "server", "nginx/1.24.0"),
        ("aa:bb:cc:00:00:01", "192.168.1.20", "ports", "port.443", "open"),
        ("aa:bb:cc:00:00:02", "192.168.1.21", "http", "server", "Microsoft-IIS/10.0"),
        ("aa:bb:cc:00:00:02", "192.168.1.21", "ports", "port.80", "open"),
    ] {
        sqlx::query("INSERT INTO iot_observations (mac, ip, source, key, value, observed_at) VALUES (?, ?, ?, ?, ?, 't')")
            .bind(mac)
            .bind(ip)
            .bind(source)
            .bind(key)
            .bind(value)
            .execute(&app.pool)
            .await
            .unwrap();
    }

    let (status, body) = call(&app, "IT Manager", "GET", "/api/servers/services", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hosts = body["hosts"].as_array().unwrap();
    assert_eq!(hosts.len(), 2, "{body}");
    let vps = &hosts[0];
    assert_eq!((vps["kind"].as_str(), vps["name"].as_str(), vps["exposed"].as_i64()), (Some("ssh"), Some("vps"), Some(1)));
    let mysql = service(vps, "mysql");
    assert_eq!((mysql["exposed"].as_bool(), mysql["note"].as_str(), mysql["proposals"].as_array().map(Vec::len)), (Some(true), Some("exposed"), Some(0)));
    assert_eq!(service(vps, "wireguard")["note"], "not_checkable");
    assert!(vps["services"].as_array().unwrap().iter().all(|s| s["service"] != "docker"), "docker-compose alone is not Docker");
    let scan = &hosts[1];
    assert_eq!((scan["kind"].as_str(), scan["id"].as_str(), scan["address"].as_str()), (Some("scan"), Some("aa:bb:cc:00:00:01"), Some("192.168.1.20")));
    assert_eq!(service(scan, "nginx")["evidence"], "banner");

    for role in ["Viewer", "Worker", "Manager"] {
        let (status, _) = call(&app, role, "GET", "/api/servers/services", None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role}");
    }
}
