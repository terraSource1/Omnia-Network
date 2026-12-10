// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Server-side areas (`areas.rs`): every route has an area or the common mark, and a user
//! limited to some areas is refused the others with 403 `area_not_allowed`.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::areas;
use omnia_backend_rust::sessions;
use serde_json::json;
use tower::ServiceExt;

/// The routes app.rs mounts (and the routers it merges), as the route_levels test reads them.
fn mounted_paths() -> Vec<String> {
    let route = regex::Regex::new(r#"\.route\("([^"]+)""#).unwrap();
    let sources = concat!(include_str!("../../src/app.rs"), include_str!("../../src/canary.rs"), include_str!("../../src/host_inventory/routes.rs"), include_str!("../../src/updates/import.rs"), include_str!("../../src/updates/rules_bundle/routes.rs"), include_str!("../../src/vuln/import_routes.rs"), include_str!("../../src/packs/routes.rs"), include_str!("../../src/hardware_triage/routes.rs"), include_str!("../../src/iot/manual.rs"), include_str!("../../src/login_defense/routes.rs"), include_str!("../../src/password_policy.rs"), include_str!("../../src/rate_limit.rs"), include_str!("../../src/integrity_routes.rs"), include_str!("../../src/maintenance/plans.rs"), include_str!("../../src/maintenance/checks.rs"), include_str!("../../src/maintenance/assets.rs"), include_str!("../../src/maintenance/signals.rs"));
    let mut paths: Vec<String> = route.captures_iter(sources).map(|c| c[1].to_string()).collect();
    paths.sort();
    paths.dedup();
    paths
}

#[test]
fn every_route_has_an_area_or_the_common_mark() {
    let param = regex::Regex::new(r"[:*][a-z_]+").unwrap();
    let paths = mounted_paths();
    assert!(paths.len() > 150, "found only {} routes", paths.len());
    let missing: Vec<&String> = paths.iter().filter(|p| areas::area_of(&param.replace_all(p, "1")).is_none()).collect();
    assert!(missing.is_empty(), "routes without an area or the common mark in areas.rs: {missing:?}");
}

async fn send(app: &TestApp, token: &str, method: &str, uri: &str) -> Response {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    app.from(LAN_CLIENT).oneshot(request.body(Body::empty()).unwrap()).await.unwrap()
}

async fn user(app: &TestApp, name: &str, role: &str, allowed_areas: Option<&str>) -> String {
    sqlx::query("INSERT INTO users (username, password, role, allowed_areas) VALUES (?, 'x', ?, ?)")
        .bind(name)
        .bind(role)
        .bind(allowed_areas)
        .execute(&app.pool)
        .await
        .unwrap();
    sessions::create(&app.pool, name, role, "10.99.0.7").await.unwrap()
}

#[tokio::test]
async fn read_user_limited_to_one_area_is_refused_elsewhere() {
    let app = TestApp::new("area-limited").await;
    let reader = user(&app, "reader", "Viewer", Some(r#"["manutenzione"]"#)).await;

    // its own area answers (whatever the handler says on this bare schema, it is not the area refusal)
    let own = send(&app, &reader, "GET", "/api/calendar/holidays").await;
    assert_ne!(own.status(), StatusCode::FORBIDDEN);

    for path in ["/api/automations/log", "/api/it-assets/scan-history", "/api/security/malware-engine", "/api/fleet/vertical-presets"] {
        let response = send(&app, &reader, "GET", path).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
        let body = json_body(response).await;
        assert_eq!(body["detail"], "area_not_allowed", "{path}");
    }
    let body = json_body(send(&app, &reader, "GET", "/api/settings/session-timeout").await).await;
    assert_eq!(body, json!({ "detail": "area_not_allowed", "area": "settings" }));

    // common routes stay open: threats, the shared device list, the language
    for path in ["/api/security/threats", "/api/warehouses", "/api/auth/me/language", "/api/alerts/status"] {
        assert_ne!(send(&app, &reader, "GET", path).await.status(), StatusCode::FORBIDDEN, "{path}");
    }
}

#[tokio::test]
async fn role_check_comes_before_the_area() {
    let app = TestApp::new("area-role-first").await;
    let worker = user(&app, "w", "Worker", Some(r#"["scanner-lan"]"#)).await;
    let response = send(&app, &worker, "PUT", "/api/settings/session-timeout").await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(json_body(response).await, json!({ "detail": "Permessi insufficienti per questa operazione." }));
}

#[tokio::test]
async fn admins_have_every_area() {
    let app = TestApp::new("area-admin").await;
    for (name, role) in [("boss", "Administrator"), ("it", "IT Manager")] {
        let token = user(&app, name, role, Some(r#"["monitor-struttura"]"#)).await;
        for path in ["/api/settings/session-timeout", "/api/automations/log", "/api/brand-new-route"] {
            let response = send(&app, &token, "GET", path).await;
            assert_ne!(response.status(), StatusCode::FORBIDDEN, "{role} {path}");
        }
    }
}

#[tokio::test]
async fn area_changes_apply_on_the_next_request_and_old_accounts_keep_everything() {
    let app = TestApp::new("area-live").await;
    // NULL or an empty list: an account that never had areas set (and sessions of users not in the table)
    for (name, stored) in [("legacy", None), ("empty", Some("[]"))] {
        let token = user(&app, name, "Viewer", stored).await;
        assert_ne!(send(&app, &token, "GET", "/api/settings/session-timeout").await.status(), StatusCode::FORBIDDEN, "{name}");
    }
    let ghost = sessions::create(&app.pool, "ghost", "Viewer", "10.99.0.7").await.unwrap();
    assert_ne!(send(&app, &ghost, "GET", "/api/settings/session-timeout").await.status(), StatusCode::FORBIDDEN);

    let token = user(&app, "Mara", "Viewer", Some(r#"["settings"]"#)).await;
    assert_eq!(send(&app, &token, "GET", "/api/settings/session-timeout").await.status(), StatusCode::OK);
    sqlx::query("UPDATE users SET allowed_areas = '[\"manutenzione\"]' WHERE username = 'Mara'").execute(&app.pool).await.unwrap();
    assert_eq!(send(&app, &token, "GET", "/api/settings/session-timeout").await.status(), StatusCode::FORBIDDEN);
    // an Admin's change applies to the very next request, without a new login
    sqlx::query("UPDATE users SET allowed_areas = '[\"settings\"]' WHERE username = 'Mara'").execute(&app.pool).await.unwrap();
    assert_eq!(send(&app, &token, "GET", "/api/settings/session-timeout").await.status(), StatusCode::OK);
}

#[tokio::test]
async fn monitoring_pages_and_their_settings_share_one_area() {
    let app = TestApp::new("area-pages").await;
    // session 19l: a network user opens SNMP, Traffic and unauthorized devices with their settings;
    // the Log page (failed-login lines can hold mistyped passwords) is the settings area as a whole
    let network = user(&app, "net", "Viewer", Some(r#"["infrastruttura-rete"]"#)).await;
    let config = user(&app, "conf", "Viewer", Some(r#"["settings"]"#)).await;
    for path in ["/api/snmp/settings", "/api/snmp/devices", "/api/flows/settings", "/api/flows/status", "/api/rogue/settings", "/api/rogue/devices"] {
        assert_ne!(send(&app, &network, "GET", path).await.status(), StatusCode::FORBIDDEN, "network {path}");
        let refused = send(&app, &config, "GET", path).await;
        assert_eq!(json_body(refused).await, json!({ "detail": "area_not_allowed", "area": "infrastruttura-rete" }), "settings {path}");
    }
    // the Wazuh connector settings are Admin only, reads included (security test 2026-11-17)
    assert_eq!(send(&app, &config, "GET", "/api/logs/wazuh").await.status(), StatusCode::FORBIDDEN);
    for path in ["/api/logs/status", "/api/logs/events", "/api/logs/settings", "/api/logs/fim/agents"] {
        assert_ne!(send(&app, &config, "GET", path).await.status(), StatusCode::FORBIDDEN, "settings {path}");
        let refused = send(&app, &network, "GET", path).await;
        assert_eq!(json_body(refused).await, json!({ "detail": "area_not_allowed", "area": "settings" }), "network {path}");
    }
    // the area never lowers the role level: changing the settings stays Admin
    let worker = user(&app, "w", "Worker", Some(r#"["infrastruttura-rete"]"#)).await;
    assert_eq!(send(&app, &worker, "PUT", "/api/snmp/settings").await.status(), StatusCode::FORBIDDEN);
}
