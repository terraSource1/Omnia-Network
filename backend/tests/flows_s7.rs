// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 7, flows and OT: the collector's routes, a real UDP listener on 127.0.0.1:0 fed
//! with NetFlow v5 from an allowed and an unlisted source, the threat-feed entry, and the OT
//! inventory routes. One test function drives the process-wide collector in order.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::flow_collector::aggregate::{OtProtocol, OtSighting};
use omnia_backend_rust::flow_collector::reader::FlowRecord;
use omnia_backend_rust::flow_collector::{self, listener, store, Kind};
use omnia_backend_rust::{ot_assets, sessions};
use serde_json::{json, Value};
use std::time::Duration;
use tower::ServiceExt;

const HOSTILE: &str = "<img src=x onerror=alert(1)>\u{202e}evil";

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    let request = match body {
        Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    };
    let response = app.from(LAN_CLIENT).oneshot(request.unwrap()).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

/// One NetFlow v5 record 10.0.0.5:40000 -> 10.0.0.9:502/tcp, 3 packets, 180 bytes.
fn v5_datagram() -> Vec<u8> {
    let mut out = vec![0, 5, 0, 1];
    out.extend_from_slice(&[0; 20]);
    out.extend_from_slice(&[10, 0, 0, 5, 10, 0, 0, 9]);
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&3u32.to_be_bytes());
    out.extend_from_slice(&180u32.to_be_bytes());
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&40000u16.to_be_bytes());
    out.extend_from_slice(&502u16.to_be_bytes());
    out.extend_from_slice(&[0, 0x18, 6, 0]);
    out.extend_from_slice(&[0; 8]);
    out
}

async fn stat(app: &TestApp, admin: &str, name: &str) -> u64 {
    let (_, status) = send(app, admin, "GET", "/api/flows/status", None).await;
    status["stats"]["netflow"][name].as_u64().unwrap_or(0)
}

async fn wait_for(app: &TestApp, admin: &str, name: &str, at_least: u64) -> u64 {
    for _ in 0..100 {
        let n = stat(app, admin, name).await;
        if n >= at_least {
            return n;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    stat(app, admin, name).await
}

#[tokio::test]
async fn flows_and_ot_end_to_end() {
    // the listener binds an ephemeral loopback port, never 2055
    std::env::set_var(flow_collector::NETFLOW_ADDR_ENV, "127.0.0.1:0");
    std::env::set_var(flow_collector::SFLOW_ADDR_ENV, "127.0.0.1:0");
    std::env::remove_var(flow_collector::ENV);
    let app = TestApp::new("flows-s7").await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let worker = common::session_with_user(&app.pool, "floor", "Worker").await;

    // off by default: nothing listens
    let (status, body) = send(&app, &worker, "GET", "/api/flows/status", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["listeners"]["netflow"]["listening"], false);
    assert_eq!(body["settings"]["netflow_enabled"], false);

    // only an Admin changes the settings; bad exporters are refused with a code
    let on = json!({ "netflow_enabled": true, "exporters": ["127.0.0.1"] });
    assert_eq!(send(&app, &worker, "PUT", "/api/flows/settings", Some(on.clone())).await.0, StatusCode::FORBIDDEN);
    let (status, body) = send(&app, &admin, "PUT", "/api/flows/settings", Some(json!({ "exporters": [HOSTILE] }))).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_exporter")));
    let (status, body) = send(&app, &admin, "PUT", "/api/flows/settings", Some(on)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["listeners"]["netflow"]["listening"], true, "{body}");
    assert_eq!(body["listeners"]["sflow"]["listening"], false);
    let addr = listener::bound_addr(Kind::Netflow).await.expect("bound");
    assert!(addr.ip().is_loopback() && addr.port() != 2055);

    // an allowed exporter is decoded
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sender.send_to(&v5_datagram(), addr).await.unwrap();
    assert_eq!(wait_for(&app, &admin, "flows", 1).await, 1);
    sender.send_to(&[0xde, 0xad], addr).await.unwrap();
    assert_eq!(wait_for(&app, &admin, "decode_errors", 1).await, 1);

    // an unlisted source is counted and dropped
    let (status, _) = send(&app, &admin, "PUT", "/api/flows/settings", Some(json!({ "netflow_enabled": true, "exporters": ["10.9.9.9"] }))).await;
    assert_eq!(status, StatusCode::OK);
    sender.send_to(&v5_datagram(), addr).await.unwrap();
    assert_eq!(wait_for(&app, &admin, "unlisted", 1).await, 1);
    assert_eq!(stat(&app, &admin, "flows").await, 1);

    // switched off: the socket closes
    let (_, body) = send(&app, &admin, "PUT", "/api/flows/settings", Some(json!({ "netflow_enabled": false }))).await;
    assert_eq!(body["listeners"]["netflow"]["listening"], false);
    assert!(listener::bound_addr(Kind::Netflow).await.is_none());

    // a minute with traffic to a threat-feed address: summary, hourly pair, threat entry (no block)
    let collector = flow_collector::collector(false);
    let flow = |src: &str, dst: &str, dport: u16| FlowRecord { src: src.parse().unwrap(), dst: dst.parse().unwrap(), src_port: 51000, dst_port: dport, proto: 6, bytes: 4000, packets: 4 };
    // minutes ahead of the clock: the listener above already opened the current one
    let base = (omnia_backend_rust::util_time::now_secs() as i64 / 60 + 10) * 60;
    collector.add_flows(&[flow("10.0.0.5", "185.156.73.54", 443), flow("10.0.0.5", "10.0.0.9", 502)], base);
    let summary = collector.roll(base + 60).expect("minute ended");
    store::after_minute(app.ctx.clone(), collector.clone(), summary).await;
    // the minute's totals and talkers went to the metric history (source "flow")
    assert!(omnia_backend_rust::metrics_store::metrics_of(&app.pool, "flows").await.contains(&"flows.bytes".to_string()));
    assert!(omnia_backend_rust::metrics_store::metrics_of(&app.pool, "ip:10.0.0.5").await.contains(&"flow.sent_bytes".to_string()));
    let (_, overview) = send(&app, &worker, "GET", "/api/flows/summary?minutes=60", None).await;
    assert!(overview["pairs"].as_array().unwrap().iter().any(|p| p["dst"] == "185.156.73.54"), "{overview}");
    assert!(overview["ports"].as_array().unwrap().iter().any(|p| p["port"] == 502));
    let (_, hits) = send(&app, &worker, "GET", "/api/flows/threat-hits", None).await;
    assert_eq!(hits["hits"][0]["local"], "10.0.0.5", "{hits}");
    let threat: (String, String, String, String) = sqlx::query_as("SELECT threat_type, source_ip, defense_action, details_msg FROM Network_Threats WHERE threat_type = ?")
        .bind(store::THREAT_TYPE)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!((threat.0.as_str(), threat.1.as_str(), threat.2.as_str()), (store::THREAT_TYPE, "10.0.0.5", "none"));
    assert!(threat.3.contains("flows.threat_feed_hit"));
    let (status, history) = send(&app, &worker, "GET", "/api/flows/history?hours=168", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(history["pairs"].as_array().unwrap().iter().any(|p| p["dst"] == "185.156.73.54"), "{history}");

    // the OT endpoint of that minute is in the inventory, as a device
    let (status, list) = send(&app, &worker, "GET", "/api/ot/assets", None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let plc = list["assets"].as_array().unwrap().iter().find(|a| a["ip"] == "10.0.0.9").cloned().expect("PLC listed");
    assert_eq!((plc["role"].as_str(), plc["protocols"][0].as_str()), (Some("device"), Some("modbus_tcp")));
    let id = plc["id"].as_i64().unwrap();

    // editing: Admin only, device-like text cleaned, unknown ids 404
    let edit = json!({ "name": HOSTILE, "brand": "Siemens", "confirmed": true });
    assert_eq!(send(&app, &worker, "PUT", &format!("/api/ot/assets/{id}"), Some(edit.clone())).await.0, StatusCode::FORBIDDEN);
    let (status, edited) = send(&app, &admin, "PUT", &format!("/api/ot/assets/{id}"), Some(edit.clone())).await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    assert_eq!(edited["confirmed"], true);
    assert!(!edited["name"].as_str().unwrap().contains('\u{202e}'));
    assert_eq!(edited["edited_by"], "boss");
    assert_eq!(send(&app, &admin, "PUT", "/api/ot/assets/99999", Some(edit)).await.0, StatusCode::NOT_FOUND);
    // a later sysDescr never overwrites what the Admin set
    ot_assets::note_snmp_identity(&app.pool, "10.0.0.9".parse().unwrap(), "Schneider Electric, M340, V3.1").await.unwrap();
    let brand: String = sqlx::query_scalar("SELECT brand FROM ot_assets WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(brand, "Siemens");
    ot_assets::note_sightings(&app.pool, &[OtSighting { ip: "10.0.0.9".parse().unwrap(), protocol: OtProtocol::S7comm, server: true, bytes: 1 }], false).await.unwrap();
    assert_eq!(send(&app, &admin, "POST", "/api/ot/refresh", None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &worker, "DELETE", &format!("/api/ot/assets/{id}"), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &admin, "DELETE", &format!("/api/ot/assets/{id}"), None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &admin, "DELETE", &format!("/api/ot/assets/{id}"), None).await.0, StatusCode::NOT_FOUND);
}
