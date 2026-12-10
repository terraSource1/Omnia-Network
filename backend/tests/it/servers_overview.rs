// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20b-srv B: the remote server nodes are kept in the database (listed again after a
//! restart, removable by an Admin with their history and an audit entry), and
//! `GET /api/servers/overview` lists every server whatever its source (Python agent nodes, Omnia
//! agents that are servers, SSH inventory hosts) with its status, latest measured values, open
//! alerts and detail link. Nothing that was not measured gets a value.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::metrics_store::{record_samples, Sample};
use omnia_backend_rust::util_time::now_secs;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn call(app: &TestApp, role: &str, method: &str, uri: &str) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, &format!("user-{role}"), role).await;
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

/// A Python server agent's push from this machine, with the token of its server.
async fn push(app: &TestApp, body: Value) -> StatusCode {
    let token = common::server_token(&app.pool, body["server_id"].as_str().unwrap_or("remote-server")).await;
    let request = Request::builder().method("POST").uri("/api/server/telemetry-push").header("content-type", "application/json").header("x-server-token", token);
    app.from("127.0.0.1:50000").oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap().status()
}

async fn overview(app: &TestApp, query: &str) -> Vec<Value> {
    let (status, body) = call(app, "Viewer", "GET", &format!("/api/servers/overview{query}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["summary"]["total"].as_u64(), body["servers"].as_array().map(|s| s.len() as u64));
    body["servers"].as_array().unwrap().clone()
}

fn row<'a>(rows: &'a [Value], source: &str, id: &str) -> Option<&'a Value> {
    rows.iter().find(|r| r["source"] == source && r["id"] == id)
}

fn sample(target: &str, metric: &str, value: f64) -> Sample {
    Sample { source: "agent", device_id: None, target: target.into(), metric: metric.into(), value, ts: now_secs() - 30.0 }
}

#[tokio::test]
async fn a_pushed_server_is_kept_and_listed_after_a_restart() {
    let app = TestApp::new("servers-overview-nodes").await;
    let pushed = json!({
        "server_id": "ov-node-a", "server_name": "<b>Web</b>", "site_name": "Milano", "ip": "10.20.0.5",
        "server_info": { "os": "Linux 6.8" }, "hardware": { "cpu_overall_pct": 12.5, "memory": { "percent": 40.0 } },
    });
    assert_eq!(push(&app, pushed).await, StatusCode::OK);
    let stored: (String, String, String, f64) =
        sqlx::query_as("SELECT name, site, os, first_seen FROM server_nodes WHERE id = 'ov-node-a'").fetch_one(&app.pool).await.unwrap();
    assert_eq!((stored.0.as_str(), stored.1.as_str(), stored.2.as_str()), ("<b>Web</b>", "Milano", "Linux 6.8"));

    let rows = overview(&app, "").await;
    // this machine is listed as a server only when it is not a laptop or desktop (session 4q)
    let (_, answer) = call(&app, "Viewer", "GET", "/api/servers/overview").await;
    assert_eq!(answer["host"]["counts_as_server"].as_bool(), Some(row(&rows, "node", "local").is_some()), "{}", answer["host"]);
    assert!(answer["host"]["kind"].is_string() && answer["host"]["name"].is_string());
    if let Some(local) = row(&rows, "node", "local") {
        assert_eq!((local["status"].as_str(), local["link"]["server_id"].as_str()), (Some("online"), Some("local")));
    }
    let node = row(&rows, "node", "ov-node-a").expect("the pushed node");
    assert_eq!((node["status"].as_str(), node["name"].as_str(), node["os"].as_str()), (Some("online"), Some("<b>Web</b>"), Some("Linux 6.8")));
    // the push itself went to the history (server_history): the values it sent, and only those
    assert_eq!(node["metrics"], json!({ "cpu": 12.5, "mem": 40.0, "disk": null, "load1": null }));
    assert_eq!(node["link"], json!({ "view": "server", "server_id": "ov-node-a" }));

    // a node of an earlier run, not pushed since: listed, offline, nothing measured
    sqlx::query("INSERT INTO server_nodes (id, name, site, ip, os, first_seen, last_seen) VALUES ('ov-node-old', 'Old', 'Roma', '10.20.0.9', '', 1000, 2000)")
        .execute(&app.pool)
        .await
        .unwrap();
    let (status, body) = call(&app, "Viewer", "GET", "/api/server/nodes").await;
    assert_eq!(status, StatusCode::OK);
    let old = body["nodes"].as_array().unwrap().iter().find(|n| n["id"] == "ov-node-old").cloned().expect("listed after a restart");
    assert_eq!((old["status"].as_str(), old["site"].as_str(), old["type"].as_str()), (Some("offline"), Some("Roma"), Some("remote")));
    let (status, body) = call(&app, "Viewer", "GET", "/api/server/metrics?server_id=ov-node-old").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["server_node"]["name"], "Old");
    assert_eq!(body["proactive_alarms"][0]["type"], "SERVER_OFFLINE");
    let old = overview(&app, "").await.into_iter().find(|r| r["id"] == "ov-node-old").unwrap();
    assert_eq!(old["status"], "offline");
    assert_eq!(old["metrics"], json!({ "cpu": null, "mem": null, "disk": null, "load1": null }));
    assert_eq!(old["measured_at"], Value::Null);

    // a newer reading in the history wins; what it did not measure keeps the latest stored value
    let newer = |metric: &str, value: f64| Sample { ts: now_secs() + 120.0, ..sample("srv:node:ov-node-a", metric, value) };
    record_samples(&app.pool, &[newer("cpu.percent", 77.0), newer("load.1", 1.25)]).await.unwrap();
    let node = overview(&app, "").await.into_iter().find(|r| r["id"] == "ov-node-a").unwrap();
    assert_eq!(node["metrics"], json!({ "cpu": 77.0, "mem": 40.0, "disk": null, "load1": 1.3 }));
}

#[tokio::test]
async fn agents_and_ssh_hosts_are_listed_pcs_on_request() {
    let app = TestApp::new("servers-overview-sources").await;
    omnia_backend_rust::endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    omnia_backend_rust::endpoint_inventory::ensure_tables(&app.pool).await.unwrap();
    omnia_backend_rust::host_inventory::db::ensure_schema(&app.pool).await.unwrap();
    let now = now_secs();
    let agents = [
        (1, "srv-linux", "linux", Some(now - 60.0), 0, "10.30.0.1", r#"{"os":{"family":"linux","name":"Ubuntu 24.04 LTS"}}"#),
        (2, "pc-win", "windows", Some(now - 60.0), 0, "10.30.0.2", r#"{"os":{"family":"windows","name":"Microsoft Windows 11 Pro"}}"#),
        (3, "srv-win", "windows", Some(now - 7200.0), 0, "10.30.0.3", r#"{"os":{"family":"windows","name":"Microsoft Windows Server 2022"}}"#),
        (4, "old-linux", "linux", None, 1, "10.30.0.4", r#"{}"#),
        (5, "new-linux", "linux", None, 0, "", r#"{}"#),
    ];
    for (id, host, os, seen, revoked, ip, inventory) in agents {
        sqlx::query("INSERT INTO endpoint_agents (id, hostname, os, token_hash, enrolled_at, last_seen, revoked, last_ip) VALUES (?, ?, ?, ?, 1, ?, ?, ?)")
            .bind(id).bind(host).bind(os).bind(format!("hash-{id}")).bind(seen).bind(revoked).bind(ip)
            .execute(&app.pool).await.unwrap();
        sqlx::query("INSERT INTO endpoint_inventory (agent_id, data_json, updated_at) VALUES (?, ?, 1)").bind(id).bind(inventory).execute(&app.pool).await.unwrap();
    }
    record_samples(&app.pool, &[sample("srv:agent:1", "cpu.percent", 33.0), sample("srv:agent:1", "disk.percent", 91.04)]).await.unwrap();
    for (ip, status) in [("10.30.0.1", "active"), ("10.30.0.1", "active"), ("10.30.0.1", "resolved")] {
        sqlx::query("INSERT INTO Network_Threats (threat_type, source_ip, status) VALUES ('SERVER_CPU', ?, ?)").bind(ip).bind(status).execute(&app.pool).await.unwrap();
    }
    let ssh = [(1, "db-1", "10.40.0.1", 1, None, None), (2, "db-2", "10.40.0.2", 1, Some("2026-01-01T00:00:00Z"), Some("auth_failed")), (3, "db-3", "10.40.0.3", 0, None, None)];
    for (id, name, address, enabled, collected, error) in ssh {
        sqlx::query("INSERT INTO ssh_hosts (id, name, address, username, enabled, created_at, created_by, last_collected_at, last_error) VALUES (?, ?, ?, 'omnia', ?, 'x', 'admin', ?, ?)")
            .bind(id).bind(name).bind(address).bind(enabled).bind(collected).bind(error)
            .execute(&app.pool).await.unwrap();
    }
    record_samples(&app.pool, &[sample("srv:ssh:3", "mem.percent", 61.0)]).await.unwrap();

    let rows = overview(&app, "").await;
    let linux = row(&rows, "agent", "1").expect("a Linux agent is a server");
    assert_eq!((linux["status"].as_str(), linux["kind"].as_str(), linux["os"].as_str()), (Some("online"), Some("server"), Some("Ubuntu 24.04 LTS")));
    assert_eq!(linux["metrics"], json!({ "cpu": 33.0, "mem": null, "disk": 91.0, "load1": null }));
    assert_eq!(linux["alerts"], 2, "active threats of its address, not the resolved one");
    assert_eq!(linux["link"], json!({ "view": "endpoint", "agent_id": 1 }));
    assert!(row(&rows, "agent", "2").is_none(), "a Windows PC is listed only on request");
    let win = row(&rows, "agent", "3").expect("Windows Server is a server");
    assert_eq!((win["status"].as_str(), win["alerts"].as_i64()), (Some("offline"), Some(0)));
    assert!(row(&rows, "agent", "4").is_none(), "revoked agents are gone");
    assert_eq!(row(&rows, "agent", "5").unwrap()["status"], "unknown", "never seen");

    assert_eq!(row(&rows, "ssh", "1").unwrap()["status"], "unknown", "never collected");
    let failed = row(&rows, "ssh", "2").unwrap();
    assert_eq!((failed["status"].as_str(), failed["ip"].as_str()), (Some("offline"), Some("10.40.0.2")));
    assert_eq!(failed["link"], json!({ "view": "endpoint", "ssh_host_id": 2 }));
    let disabled = row(&rows, "ssh", "3").unwrap();
    assert_eq!((disabled["status"].as_str(), disabled["metrics"]["mem"].as_f64()), (Some("unknown"), Some(61.0)));

    let with_pcs = overview(&app, "?pcs=1").await;
    assert_eq!(row(&with_pcs, "agent", "2").unwrap()["kind"], "pc");
}

#[tokio::test]
async fn deleting_a_node_is_admin_only_and_removes_its_history() {
    let app = TestApp::new("servers-overview-delete").await;
    assert_eq!(push(&app, json!({ "server_id": "ov-node-del", "ip": "10.50.0.1" })).await, StatusCode::OK);
    record_samples(&app.pool, &[sample("srv:node:ov-node-del", "cpu.percent", 5.0), sample("srv:node:ov-node-keep", "cpu.percent", 5.0)]).await.unwrap();
    for role in ["Viewer", "Worker", "Manager"] {
        assert_eq!(call(&app, role, "DELETE", "/api/server/nodes/ov-node-del").await.0, StatusCode::FORBIDDEN, "{role}");
    }
    let (status, body) = call(&app, "Administrator", "DELETE", "/api/server/nodes/ov-node-del").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM server_nodes WHERE id = 'ov-node-del'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(left, 0);
    let samples: Vec<String> = sqlx::query_scalar("SELECT target FROM metric_samples_min").fetch_all(&app.pool).await.unwrap();
    assert_eq!(samples, ["srv:node:ov-node-keep"], "only the removed server's history goes");
    let (_, nodes) = call(&app, "Viewer", "GET", "/api/server/nodes").await;
    assert!(nodes["nodes"].as_array().unwrap().iter().all(|n| n["id"] != "ov-node-del"));
    assert_eq!(call(&app, "Viewer", "GET", "/api/server/metrics?server_id=ov-node-del").await.0, StatusCode::NOT_FOUND);
    let audited: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_audit_chain WHERE event = 'server_node_deleted' AND details LIKE '%ov-node-del%'")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(audited, 1);
    let (status, body) = call(&app, "Administrator", "DELETE", "/api/server/nodes/ov-node-del").await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::NOT_FOUND, Some("node_not_found")));
    let (status, body) = call(&app, "Administrator", "DELETE", "/api/server/nodes/local").await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("local_node")));
}
