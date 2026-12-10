// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Security test 2026-11-17, group G4: backup file names on every platform (M8) and the
//! sessions a restore brings back (B21).

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{session_with_user, TestApp, LAN_CLIENT};
use tower::ServiceExt;

const PROTECTED: &str = "/api/settings/session-timeout";

async fn send(app: &TestApp, method: &str, uri: &str, token: &str, json: Option<&str>) -> Response {
    let mut builder = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    if json.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    let body = json.map(|j| Body::from(j.to_string())).unwrap_or_else(Body::empty);
    app.from(LAN_CLIENT).oneshot(builder.body(body).unwrap()).await.unwrap()
}

fn encoded(name: &str) -> String {
    percent_encoding::utf8_percent_encode(name, percent_encoding::NON_ALPHANUMERIC).to_string()
}

#[tokio::test]
async fn backup_names_never_leave_the_backup_folder() {
    let app = TestApp::new("s20t-backup-names").await;
    let token = session_with_user(&app.pool, "boss", "Administrator").await;
    let backups = app.root.join("data/backups");
    std::fs::create_dir_all(&backups).unwrap();
    std::fs::write(backups.join("omnia_backup_full_1.db"), b"SQLite format 3\0").unwrap();
    let secret = app.root.join("data/secret.env");
    std::fs::write(&secret, b"KEY=1").unwrap();

    let outside = ["..\\secret.env", "../secret.env", "..\\..\\data\\secret.env", "C:\\secret.env", "\\\\server\\share\\secret.env", "/abs/secret.env", "secrét.env"];
    for name in outside {
        let download = send(&app, "GET", &format!("/api/system/backup/download?filename={}", encoded(name)), &token, None).await;
        assert_eq!(download.status(), StatusCode::NOT_FOUND, "download {name:?}");
        let delete = send(&app, "DELETE", &format!("/api/system/backup/{}", encoded(name)), &token, None).await;
        // a name in the URL path may already be stopped by the WAF (403) before the handler
        let status = delete.status();
        assert!(matches!(status, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN), "delete {name:?}: {status}");
        let body = serde_json::json!({ "filename": name }).to_string();
        let restore = send(&app, "POST", "/api/system/backup/restore", &token, Some(&body)).await;
        assert_eq!(restore.status(), StatusCode::NOT_FOUND, "restore {name:?}");
    }
    assert!(secret.exists());

    let download = send(&app, "GET", "/api/system/backup/download?filename=omnia_backup_full_1.db", &token, None).await;
    assert_eq!(download.status(), StatusCode::OK);
    let delete = send(&app, "DELETE", "/api/system/backup/omnia_backup_full_1.db", &token, None).await;
    assert_eq!(delete.status(), StatusCode::OK);
    assert!(!backups.join("omnia_backup_full_1.db").exists());
}

#[tokio::test]
async fn a_restore_ends_every_session_and_pending_two_factor_login() {
    let app = TestApp::new("s20t-restore-sessions").await;
    // the real schema: a restore brings the database up to it (the shared test schema is partial)
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    let other = session_with_user(&app.pool, "carla", "Administrator").await;
    let created = send(&app, "POST", "/api/system/backup/create", &admin, Some(r#"{"format": "sqlite"}"#)).await;
    assert_eq!(created.status(), StatusCode::OK);
    let name = common::json_body(created).await["filename"].as_str().unwrap().to_string();

    // carla logs out after the backup: the backup still holds her session
    omnia_backend_rust::sessions::revoke(&app.pool, &other).await.unwrap();
    assert_eq!(send(&app, "GET", PROTECTED, &other, None).await.status(), StatusCode::UNAUTHORIZED);
    let now = omnia_backend_rust::totp::now_secs();
    let challenge = omnia_backend_rust::two_factor::new_challenge("boss", "Administrator", "10.99.0.7", now);

    let body = serde_json::json!({ "filename": name }).to_string();
    let restored = send(&app, "POST", "/api/system/backup/restore", &admin, Some(&body)).await;
    let status = restored.status();
    assert_eq!(status, StatusCode::OK, "{}", common::json_body(restored).await);

    assert_eq!(send(&app, "GET", PROTECTED, &other, None).await.status(), StatusCode::UNAUTHORIZED, "a closed session came back");
    assert_eq!(send(&app, "GET", PROTECTED, &admin, None).await.status(), StatusCode::UNAUTHORIZED, "every session ends");
    assert_eq!(omnia_backend_rust::two_factor::claim_challenge(&challenge, "10.99.0.7", now), None);
}
