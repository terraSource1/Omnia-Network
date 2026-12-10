// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Shield VP5 routes (session 12 D): `POST /api/shield/verify` is Admin-only and changes no
//! firewall, `GET /api/shield/checks` lists the last re-check of each protection, and the ACN
//! evidence pack still renders with the "temporary protections" section.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::sessions;
use omnia_backend_rust::shield::protections as store;
use serde_json::Value;
use tower::ServiceExt;

async fn send(app: &TestApp, token: &str, method: &str, uri: &str) -> Response {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    app.from(LAN_CLIENT).oneshot(request.body(Body::empty()).unwrap()).await.unwrap()
}

async fn protection(app: &TestApp, state: &str, enforcement: &str) -> i64 {
    let now = omnia_backend_rust::util_time::now_secs();
    sqlx::query(
        "INSERT INTO shield_protections (asset_kind, asset_id, cve, measure_id, measure_kind, state, ip, ports, allowed_sources, created_at, expires_at, enforcement) \
         VALUES ('snmp', 3, 'CVE-2017-0144', 'smb_445', 'restrict_port', ?, '10.55.0.5', '[[\"tcp\",445]]', '[\"10.0.0.0/24\"]', ?, ?, ?)",
    )
    .bind(state)
    .bind(now)
    .bind(now + 14.0 * store::DAY_SECS)
    .bind(enforcement)
    .execute(&app.pool)
    .await
    .unwrap()
    .last_insert_rowid()
}

#[tokio::test]
async fn verify_is_admin_only_and_records_a_check_per_protection() {
    let app = TestApp::new("shield-verify").await;
    store::ensure_table(&app.pool).await.unwrap();
    omnia_backend_rust::vuln::store::ensure_tables(&app.pool).await.unwrap();
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let worker = sessions::create(&app.pool, "mario", "Worker", "10.99.0.8").await.unwrap();
    let copied = protection(&app, store::COPIED, store::ENFORCEMENT_COPY).await;
    let proposed = protection(&app, store::PROPOSED, store::ENFORCEMENT_NONE).await;

    let refused = send(&app, &worker, "POST", "/api/shield/verify").await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);

    let done = send(&app, &admin, "POST", "/api/shield/verify").await;
    assert_eq!(done.status(), StatusCode::OK);
    let summary: Value = json_body(done).await;
    // the finding is not open (no vuln_findings row): gone, left to the expiry job
    assert_eq!((summary["checked"].as_i64(), summary["gone"].as_i64(), summary["verified"].as_i64()), (Some(1), Some(1), Some(0)));
    assert_eq!(store::get(&app.pool, copied).await.unwrap().unwrap().state, store::COPIED);

    let checks: Value = json_body(send(&app, &admin, "GET", "/api/shield/checks").await).await;
    let list = checks["checks"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["protection_id"].as_i64(), Some(copied));
    assert_eq!(list[0]["result"], "gone");
    assert!(list.iter().all(|c| c["protection_id"].as_i64() != Some(proposed)));

    let pdf = send(&app, &admin, "GET", "/api/compliance/report/acn/pdf?lang=it").await;
    assert_eq!(pdf.status(), StatusCode::OK);
}
