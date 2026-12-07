// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Shield VP4 (shield_watch): sightings on watched services become `shield_attempts` rows
//! and `SHIELD_EXPLOIT_ATTEMPT` threats, deduplicated, re-alerted after the pause, rate-limited,
//! never for allowed or safe-listed sources; firewall log lines; active protections; the
//! scope-filtered `GET /api/shield/attempts`.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::shield_watch::targets::{self, build, parse_allowed, Protection, Targets, Vulnerable};
use omnia_backend_rust::shield_watch::{logs, store, RateLimit, Seen, Sighting, Via, Watch, MAX_ALERTS_PER_HOUR, REALERT_AFTER_SECS, TCP, THREAT_TYPE};
use std::collections::HashSet;
use std::net::IpAddr;
use tower::ServiceExt;

const T0: f64 = 1_800_000_000.0;
const VULNERABLE: &str = "10.1.0.1";
const OTHER_SITE: &str = "10.2.0.2";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

async fn app(name: &str) -> TestApp {
    std::env::set_var("OMNIA_TESTING", "1");
    TestApp::new(name).await
}

/// KEV finding on `VULNERABLE` (445/tcp) without protection, a protection on `OTHER_SITE`
/// (502/tcp, only 10.5.0.0/24 allowed); 10.1.0.50 is a registered device.
fn targets() -> Targets {
    let vulns = [
        Vulnerable { asset_kind: "agent".into(), asset_id: 1, ip: Some(VULNERABLE.into()), cve: "CVE-2017-0144".into(), kev: true, ports: vec![("smb".into(), TCP, 445)] },
        Vulnerable { asset_kind: "snmp".into(), asset_id: 2, ip: Some(OTHER_SITE.into()), cve: "CVE-2022-1".into(), kev: false, ports: vec![("modbus".into(), TCP, 502)] },
    ];
    let protections = [Protection { id: 9, asset_kind: "snmp".into(), asset_id: 2, cve: "CVE-2022-1".into(), measure_id: "modbus".into(), ip: None, ports: vec![], allowed: parse_allowed(r#"["10.5.0.0/24"]"#) }];
    build(&vulns, &protections, HashSet::from([ip("10.1.0.50")]))
}

fn sighting(src: &str, dst: &str, port: u16) -> (Sighting, Seen) {
    (Sighting { src: ip(src), dst: ip(dst), proto: TCP, port, via: Via::Flow }, Seen { count: 2, first: T0 as i64, last: T0 as i64 })
}

async fn threats(app: &TestApp) -> Vec<(i64, String, String)> {
    sqlx::query_as("SELECT id, source_ip, severity FROM Network_Threats WHERE threat_type = ? ORDER BY id").bind(THREAT_TYPE).fetch_all(&app.pool).await.unwrap()
}

async fn rows(app: &TestApp) -> Vec<(String, String, i64, i64, Option<f64>, Option<i64>)> {
    sqlx::query_as("SELECT src_ip, target_ip, port, count, alerted_at, threat_id FROM shield_attempts ORDER BY src_ip, target_ip").fetch_all(&app.pool).await.unwrap()
}

#[tokio::test]
async fn an_unregistered_source_on_a_kev_service_alerts_once_then_again_after_the_pause() {
    let app = app("shield-watch-kev").await;
    let t = targets();
    let mut rate = RateLimit::default();
    let batch = [sighting("10.9.0.1", VULNERABLE, 445), sighting("10.1.0.50", VULNERABLE, 445), sighting("10.9.0.1", VULNERABLE, 3389)];
    store::process(&app.ctx, &t, &mut rate, &batch, T0).await.unwrap();
    let found = threats(&app).await;
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].1.as_str(), found[0].2.as_str()), ("10.9.0.1", "HIGH"));
    // the registered device and the unwatched port leave no row
    let r = rows(&app).await;
    assert_eq!(r.len(), 1);
    assert_eq!((r[0].2, r[0].3, r[0].4, r[0].5), (445, 2, Some(T0), Some(found[0].0)));

    // seen again a minute later: counted, no new alert
    store::process(&app.ctx, &t, &mut rate, &batch[..1], T0 + 60.0).await.unwrap();
    assert_eq!(rows(&app).await[0].3, 4);
    assert_eq!(rows(&app).await[0].4, Some(T0));

    // after the pause it alerts again (the active threat is updated, not duplicated)
    let later = T0 + REALERT_AFTER_SECS + 1.0;
    store::process(&app.ctx, &t, &mut rate, &batch[..1], later).await.unwrap();
    assert_eq!(rows(&app).await[0].4, Some(later));
    assert_eq!(threats(&app).await.len(), 1);
}

#[tokio::test]
async fn the_protections_allowed_sources_and_the_safe_list_never_alert() {
    let app = app("shield-watch-allowed").await;
    sqlx::query("INSERT INTO Network_Exceptions (IP_Address, Hostname, Motivo) VALUES ('10.9.0.7', 'admin-pc', 'audit')").execute(&app.pool).await.unwrap();
    let t = targets();
    let mut rate = RateLimit::default();
    let batch = [sighting("10.5.0.20", OTHER_SITE, 502), sighting("10.9.0.7", VULNERABLE, 445), sighting("10.1.0.50", OTHER_SITE, 502)];
    store::process(&app.ctx, &t, &mut rate, &batch, T0).await.unwrap();
    // only the registered device outside the protection's list is reported
    let r = rows(&app).await;
    assert_eq!(r.len(), 1);
    assert_eq!((r[0].0.as_str(), r[0].1.as_str(), r[0].2), ("10.1.0.50", OTHER_SITE, 502));
    let protection: Option<i64> = sqlx::query_scalar("SELECT protection_id FROM shield_attempts").fetch_one(&app.pool).await.unwrap();
    assert_eq!(protection, Some(9));
    let details: String = sqlx::query_scalar("SELECT details_msg FROM Network_Threats WHERE threat_type = ?").bind(THREAT_TYPE).fetch_one(&app.pool).await.unwrap();
    assert!(details.contains("shield.attempt_protected"), "{details}");
}

#[tokio::test]
async fn alerts_beyond_the_hourly_limit_are_stored_without_a_threat() {
    let app = app("shield-watch-rate").await;
    let t = targets();
    let mut rate = RateLimit::default();
    let batch: Vec<_> = (0..MAX_ALERTS_PER_HOUR + 5).map(|n| sighting(&format!("10.9.1.{}", n + 1), VULNERABLE, 445)).collect();
    store::process(&app.ctx, &t, &mut rate, &batch, T0).await.unwrap();
    assert_eq!(threats(&app).await.len(), MAX_ALERTS_PER_HOUR);
    let r = rows(&app).await;
    assert_eq!(r.len(), MAX_ALERTS_PER_HOUR + 5);
    assert_eq!(r.iter().filter(|row| row.4.is_none()).count(), 5);
    // held back ones alert once the hour has passed
    store::process(&app.ctx, &t, &mut rate, &batch, T0 + 3601.0).await.unwrap();
    assert_eq!(rows(&app).await.iter().filter(|row| row.4.is_none()).count(), 0);
}

#[tokio::test]
async fn firewall_log_lines_towards_a_watched_service_are_noted() {
    let app = app("shield-watch-logs").await;
    omnia_backend_rust::log_collector::store::ensure_tables(&app.pool).await.unwrap();
    let now = T0 as i64;
    let insert = |message: &'static str, at: f64| {
        let pool = app.pool.clone();
        async move {
            sqlx::query("INSERT INTO log_events (received_at, origin, severity, message) VALUES (?, 'syslog', 4, ?)").bind(at).bind(message).execute(&pool).await.unwrap();
        }
    };
    insert("[UFW BLOCK] IN=eth0 SRC=10.9.0.3 DST=10.1.0.1 PROTO=TCP SPT=40000 DPT=445", T0 - 30.0).await;
    insert("[UFW BLOCK] IN=eth0 SRC=10.9.0.4 DST=10.1.0.1 PROTO=TCP SPT=40000 DPT=22", T0 - 30.0).await;
    // too old: outside the window
    insert("[UFW BLOCK] IN=eth0 SRC=10.9.0.5 DST=10.1.0.1 PROTO=TCP SPT=40000 DPT=445", T0 - 7200.0).await;
    let watch = Watch::default();
    watch.set_keys(HashSet::from([(ip(VULNERABLE), TCP, 445)]));
    let mut cursor = None;
    logs::scan(&app.pool, &watch, &mut cursor, now).await.unwrap();
    let seen = watch.take();
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].0.src, seen[0].0.via), (ip("10.9.0.3"), Via::Log));
    assert_eq!(cursor, Some(3));
    // read once: the next scan finds nothing new
    logs::scan(&app.pool, &watch, &mut cursor, now).await.unwrap();
    assert!(watch.take().is_empty());
}

#[tokio::test]
async fn only_protections_in_force_are_watched() {
    let app = app("shield-watch-protections").await;
    assert!(targets::active_protections(&app.pool, T0).await.unwrap().is_empty());
    omnia_backend_rust::shield::protections::ensure_table(&app.pool).await.unwrap();
    for (state, expires, ip, ports) in [
        ("copied", T0 + 10.0, "", "[]"),
        ("proposed", T0 + 10.0, "", "[]"),
        ("applied", T0 - 10.0, "", "[]"),
        ("removed", T0 + 10.0, "", "[]"),
        ("verified", T0 + 100.0, "10.1.0.1", r#"[["tcp", 445], ["icmp", 1]]"#),
    ] {
        sqlx::query(
            "INSERT INTO shield_protections (asset_kind, asset_id, cve, measure_id, state, ip, ports, allowed_sources, created_at, expires_at) \
             VALUES ('agent', 1, 'CVE-1', 'm', ?, ?, ?, '[\"10.0.0.0/8\"]', 0, ?)",
        )
        .bind(state)
        .bind(ip)
        .bind(ports)
        .bind(expires)
        .execute(&app.pool)
        .await
        .unwrap();
    }
    let active = targets::active_protections(&app.pool, T0).await.unwrap();
    assert_eq!(active.iter().map(|p| p.id).collect::<Vec<_>>(), vec![1, 5]);
    assert_eq!((active[0].ip, active[0].ports.len()), (None, 0));
    assert_eq!((active[1].ip, active[1].ports.clone()), (Some(ip(VULNERABLE)), vec![(TCP, 445)]));
    assert!(active[1].allowed[0].contains(ip("10.20.30.40")));
}

async fn place_two_sites(app: &TestApp) {
    let pool = &app.pool;
    omnia_backend_rust::structure::store::ensure_tables(pool).await.unwrap();
    sqlx::query("INSERT INTO Asset_Hardware (ID, Nome, IP_Address, MAC_Address) VALUES (1, 'x', '10.1.0.1', 'AA:AA:AA:AA:AA:01'), (2, 'y', '10.2.0.2', 'BB:BB:BB:BB:BB:02')")
        .execute(pool)
        .await
        .unwrap();
    for (site, n) in [("Hannover", 1), ("Milano", 2)] {
        for sql in [
            format!("INSERT INTO structure_sites (id, name, legacy_location, created_at, updated_at) VALUES ({n}, 'S{n}', '{site}', 0, 0)"),
            format!("INSERT INTO structure_buildings (id, site_id, name, created_at, updated_at) VALUES ({n}, {n}, 'B', 0, 0)"),
            format!("INSERT INTO structure_floors (id, building_id, name, created_at, updated_at) VALUES ({n}, {n}, 'F', 0, 0)"),
            format!("INSERT INTO structure_zones (id, site_id, floor_id, name, created_at, updated_at) VALUES ({n}, {n}, {n}, 'Z', 0, 0)"),
            format!("INSERT INTO structure_device_zones (kind, device_id, zone_id, assigned_at) VALUES ('hardware', {n}, {n}, 0)"),
        ] {
            sqlx::query(&sql).execute(pool).await.unwrap();
        }
    }
}

async fn user(app: &TestApp, name: &str, role: &str, scope: Option<&str>, location: &str) -> String {
    sqlx::query("INSERT INTO users (username, password, role, scope, assigned_location) VALUES (?, 'x', ?, ?, ?)")
        .bind(name)
        .bind(role)
        .bind(scope)
        .bind(location)
        .execute(&app.pool)
        .await
        .unwrap();
    omnia_backend_rust::sessions::create(&app.pool, name, role, "10.99.0.7").await.unwrap()
}

async fn get(app: &TestApp, token: Option<&str>, uri: &str) -> (StatusCode, serde_json::Value) {
    let mut request = Request::get(uri);
    if let Some(token) = token {
        request = request.header("cookie", format!("omnia_session={token}"));
    }
    let response = app.from(LAN_CLIENT).oneshot(request.body(Body::empty()).unwrap()).await.unwrap();
    let status = response.status();
    let body = if status == StatusCode::OK { json_body(response).await } else { serde_json::Value::Null };
    (status, body)
}

#[tokio::test]
async fn the_attempts_route_is_cut_to_the_callers_devices() {
    let app = app("shield-watch-route").await;
    place_two_sites(&app).await;
    let mut rate = RateLimit::default();
    store::process(&app.ctx, &targets(), &mut rate, &[sighting("10.9.0.1", VULNERABLE, 445), sighting("10.9.0.2", OTHER_SITE, 502)], T0).await.unwrap();

    let (status, _) = get(&app, None, "/api/shield/attempts").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let admin = user(&app, "admin", "Administrator", None, "").await;
    let (status, body) = get(&app, Some(&admin), "/api/shield/attempts?limit=10").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["attempts"].as_array().unwrap().len(), 2);
    assert!(body["watching"].is_number());

    let local = user(&app, "local-x", "Worker", Some("Local"), "Hannover").await;
    let (status, body) = get(&app, Some(&local), "/api/shield/attempts").await;
    assert_eq!(status, StatusCode::OK);
    let list = body["attempts"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["target_ip"], VULNERABLE);
    assert_eq!(list[0]["kev"], true);
    assert_eq!(list[0]["protected"], false);
    assert!(body["watching"].is_null());
}

#[tokio::test]
async fn prune_keeps_the_table_bounded() {
    let app = app("shield-watch-prune").await;
    let mut rate = RateLimit::default();
    store::process(&app.ctx, &targets(), &mut rate, &[sighting("10.9.0.1", VULNERABLE, 445)], T0).await.unwrap();
    store::prune(&app.pool, false, T0 + 29.0 * 86_400.0).await.unwrap();
    assert_eq!(rows(&app).await.len(), 1);
    store::prune(&app.pool, true, T0 + 16.0 * 86_400.0).await.unwrap();
    assert!(rows(&app).await.is_empty(), "Lite halves the retention");
}
