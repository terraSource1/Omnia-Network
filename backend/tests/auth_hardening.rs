// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 4, accounts: Argon2id hashes and the upgrade of older ones at login, the same answer
//! for an unknown user and a wrong password, role/scope/area validation and the content check of
//! uploaded backups (tests/no_licensing.rs shows there is no user cap).

mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::{json_body, post_json, TestApp, LAN_CLIENT};
use omnia_backend_rust::passwords;
use omnia_backend_rust::sessions;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn add_account(app: &TestApp, username: &str, hash: &str) {
    sqlx::query("INSERT INTO users (username, password, role, scope, assigned_location, allowed_areas) VALUES (?, ?, 'Worker', 'Local', 'Hannover', '[\"scanner-lan\"]')")
        .bind(username)
        .bind(hash)
        .execute(&app.pool)
        .await
        .unwrap();
}

async fn stored_hash(app: &TestApp, username: &str) -> String {
    sqlx::query_scalar("SELECT password FROM users WHERE username = ?").bind(username).fetch_one(&app.pool).await.unwrap()
}

async fn login(app: &TestApp, username: &str, password: &str) -> (StatusCode, Value) {
    let body = json!({ "username": username, "password": password }).to_string();
    let response = app.from(LAN_CLIENT).oneshot(post_json("/api/login", "auth-test", &body)).await.unwrap();
    (response.status(), json_body(response).await)
}

async fn as_admin(app: &TestApp, method: Method, uri: &str, body: Value) -> (StatusCode, Value) {
    let token = sessions::create(&app.pool, "admin", "Administrator", "10.99.0.7").await.unwrap();
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    (response.status(), json_body(response).await)
}

fn new_user(username: &str) -> Value {
    json!({
        "username": username, "password": "User-Pass-12", "role": "Worker", "scope": "Local",
        "assigned_location": "Hannover", "assigned_department": "IT", "allowed_areas": ["scanner-lan", "manutenzione"],
    })
}

#[tokio::test]
async fn new_hashes_are_argon2id_with_owasp_parameters() {
    let app = TestApp::new("auth-argon2").await;
    let (status, _) = as_admin(&app, Method::POST, "/api/users", new_user("fresh")).await;
    assert_eq!(status, StatusCode::OK);
    let hash = stored_hash(&app, "fresh").await;
    assert!(hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{hash}");
    assert_eq!(login(&app, "fresh", "User-Pass-12").await.0, StatusCode::OK);
}

#[tokio::test]
async fn an_old_pbkdf2_login_works_and_is_upgraded() {
    let app = TestApp::new("auth-upgrade").await;
    add_account(&app, "veteran", &passwords::hash_password_pbkdf2("Old-Pass-1")).await;
    let (status, body) = login(&app, "veteran", "Old-Pass-1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hash = stored_hash(&app, "veteran").await;
    assert!(passwords::is_current_format(&hash) && hash.starts_with("$argon2id$"), "{hash}");
    // the upgraded hash still opens the account, and only with the right password
    assert_eq!(login(&app, "veteran", "Old-Pass-1").await.0, StatusCode::OK);
    assert_eq!(login(&app, "veteran", "Old-Pass-2").await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn unknown_user_and_wrong_password_get_the_same_answer() {
    let app = TestApp::new("auth-same-answer").await;
    add_account(&app, "known", &passwords::hash_password("Right-Pass-1")).await;
    let started = std::time::Instant::now();
    let wrong = login(&app, "known", "Wrong-Pass-1").await;
    let wrong_time = started.elapsed();
    let started = std::time::Instant::now();
    let unknown = login(&app, "nobody-here", "Wrong-Pass-1").await;
    let unknown_time = started.elapsed();
    assert_eq!(wrong.0, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong, unknown);
    // the unknown user costs an Argon2id verification too (a loose bound: CI machines vary)
    assert!(unknown_time * 4 >= wrong_time, "unknown {unknown_time:?} vs wrong {wrong_time:?}");
}

#[tokio::test]
async fn role_scope_and_areas_must_be_known() {
    let app = TestApp::new("auth-validation").await;
    for (field, value, id) in [
        ("role", json!("Superuser"), "invalid_role"),
        ("scope", json!("Everywhere"), "invalid_scope"),
        ("allowed_areas", json!(["scanner-lan", "Città"]), "invalid_area"),
        ("allowed_areas", json!([1]), "invalid_area"),
    ] {
        let mut user = new_user("checked");
        user[field] = value;
        let (status, body) = as_admin(&app, Method::POST, "/api/users", user.clone()).await;
        assert_eq!((status, body["detail"].as_str()), (StatusCode::BAD_REQUEST, Some(id)), "POST {field}");
        let (status, body) = as_admin(&app, Method::PUT, "/api/users/checked", user).await;
        assert_eq!((status, body["detail"].as_str()), (StatusCode::BAD_REQUEST, Some(id)), "PUT {field}");
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users").fetch_one(&app.pool).await.unwrap();
    assert_eq!(count, 0);
    let mut viewer = new_user("viewer");
    viewer["role"] = json!("Viewer");
    viewer["scope"] = json!("Global");
    viewer["allowed_areas"] = json!([]);
    assert_eq!(as_admin(&app, Method::POST, "/api/users", viewer).await.0, StatusCode::OK);
}

async fn upload(app: &TestApp, name: &str, content: &[u8]) -> (StatusCode, Value) {
    let token = sessions::create(&app.pool, "admin", "Administrator", "10.99.0.7").await.unwrap();
    let boundary = "omnia-test-boundary";
    let mut body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(content);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let request = Request::post("/api/system/backup/upload")
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", format!("multipart/form-data; boundary={boundary}"))
        .body(Body::from(body))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    (response.status(), json_body(response).await)
}

fn uploaded_files(app: &TestApp) -> usize {
    let dir = app.root.join("data/backups");
    std::fs::read_dir(dir).map(|d| d.filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().starts_with("omnia_uploaded_")).count()).unwrap_or(0)
}

#[tokio::test]
async fn backups_with_the_wrong_content_are_refused() {
    let app = TestApp::new("auth-backup-magic").await;
    let (status, body) = upload(&app, "fake.db", b"MZ\x90\x00 not a database at all").await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("Uploaded database is corrupted: file is not a database")));
    let (status, _) = upload(&app, "fake.zip", b"#!/bin/sh\nrm -rf /\n").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = upload(&app, "dump.sql", b"INSERT INTO t VALUES ('\xff\xfe');").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = upload(&app, "empty.zip", b"").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(uploaded_files(&app), 0, "refused uploads are not kept");

    let (status, body) = upload(&app, "dump.sql", "INSERT INTO t VALUES ('città');".as_bytes()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut zip = b"PK\x03\x04".to_vec();
    zip.extend_from_slice(&[0u8; 26]);
    let (status, body) = upload(&app, "bundle.zip", &zip).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}
