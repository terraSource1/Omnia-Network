// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The nightly backup: it runs when due, keeps the newest N automatic copies, never touches a
//! manual backup or any other file, and does nothing when switched off.

use super::routes::{parse_update, Update};
use super::*;
use crate::context::AppContext;
use chrono::NaiveDate;

async fn ctx(name: &str) -> AppContext {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("omnia-autobackup-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("data")).unwrap();
    let settings = crate::config::Settings {
        project_root: root.clone(),
        db_path: root.join("data/test.db"),
        agent_token: String::new(),
        cors_origins: Vec::new(),
        web_dir: root.join("frontend"),
        lite: false,
        wol_broadcast: "127.0.0.1:9".into(),
        local_console_trusted: true,
    };
    let ctx = crate::app::context(settings).await.unwrap();
    sqlx::query("CREATE TABLE IF NOT EXISTS system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&ctx.pool).await.unwrap();
    sqlx::query("CREATE TABLE IF NOT EXISTS probe (id INTEGER PRIMARY KEY, v TEXT)").execute(&ctx.pool).await.unwrap();
    sqlx::query("INSERT INTO probe (v) VALUES ('x')").execute(&ctx.pool).await.unwrap();
    ctx
}

fn at(day: &str, hour: u32, minute: u32) -> NaiveDateTime {
    NaiveDate::parse_from_str(day, "%Y-%m-%d").unwrap().and_hms_opt(hour, minute, 0).unwrap()
}

fn day(text: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(text, "%Y-%m-%d").ok()
}

/// Files a person or another tool put in the backup folder; the retention must leave them all.
const MANUAL: [&str; 8] = [
    "omnia_archive_full_20200101_000000.zip",
    "omnia_archive_full_20200101_000000.meta.json",
    "omnia_backup_full_20200101_000000.db",
    "omnia_uploaded_20200101_000000_old.zip",
    "omnia_database_backup_20200101_000000.db",
    "omnia_auto_full_notes.zip",
    "omnia_auto_full_20200101_000000.zip.bak",
    "readme.txt",
];

#[test]
fn only_exact_automatic_names_count_as_copies() {
    assert!(is_auto_copy("omnia_auto_full_20261112_023000.zip"));
    assert_eq!(auto_file_name("20261112_023000"), "omnia_auto_full_20261112_023000.zip");
    for name in MANUAL.iter().chain(&["omnia_auto_full_20261112-023000.zip", "omnia_auto_full_2026111_023000.zip", "xomnia_auto_full_20261112_023000.zip"]) {
        assert!(!is_auto_copy(name), "{name}");
    }
}

#[test]
fn due_once_a_day_from_the_set_time() {
    assert!(!due(at("2026-11-12", 2, 29), 2, 30, day("2026-11-11")));
    assert!(due(at("2026-11-12", 2, 30), 2, 30, day("2026-11-11")));
    assert!(due(at("2026-11-12", 14, 0), 2, 30, None), "missed while down: runs later the same day");
    assert!(!due(at("2026-11-12", 23, 59), 2, 30, day("2026-11-12")));
    assert!(!due(at("2026-11-13", 0, 10), 2, 30, day("2026-11-11")), "never on the next day before the time");
    assert_eq!(next_run(at("2026-11-12", 1, 0), 2, 30, day("2026-11-11")), at("2026-11-12", 2, 30));
    assert_eq!(next_run(at("2026-11-12", 3, 0), 2, 30, day("2026-11-12")), at("2026-11-13", 2, 30));
    assert_eq!(next_run(at("2026-11-12", 3, 0), 2, 30, day("2026-11-11")), at("2026-11-12", 3, 0));
}

#[test]
fn the_loop_is_off_in_tests_unless_turned_on() {
    assert!(loop_allowed(false, None));
    assert!(!loop_allowed(false, Some("off")));
    assert!(!loop_allowed(true, None));
    assert!(!loop_allowed(true, Some("1")));
    assert!(loop_allowed(true, Some("on")));
    assert!(!loop_allowed(true, Some("off")));
}

#[test]
fn settings_updates_are_validated() {
    assert_eq!(parse_update(br#"{"enabled": false, "hour": 3, "minute": 15, "keep": 10}"#), Ok(Update { enabled: Some(false), hour: Some(3), minute: Some(15), keep: Some(10) }));
    assert_eq!(parse_update(br#"{}"#), Ok(Update::default()));
    assert_eq!(parse_update(br#"{"hour": 24}"#), Err("bad_hour"));
    assert_eq!(parse_update(br#"{"minute": 60}"#), Err("bad_minute"));
    assert_eq!(parse_update(br#"{"keep": 0}"#), Err("bad_keep"));
    assert_eq!(parse_update(br#"{"keep": 31}"#), Err("bad_keep"));
    assert_eq!(parse_update(br#"{"enabled": "yes"}"#), Err("bad_enabled"));
    assert_eq!(parse_update(br#"{"path": "/"}"#), Err("unknown_field"));
    assert_eq!(parse_update(b"[]"), Err("bad_json"));
}

#[test]
fn retention_keeps_the_newest_copies_and_nothing_else_is_deleted() {
    let dir = std::env::temp_dir().join(format!("omnia-autobackup-retention-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for name in MANUAL {
        std::fs::write(dir.join(name), b"manual").unwrap();
    }
    for d in 1..=9 {
        let stamp = format!("202611{d:02}_023000");
        std::fs::write(dir.join(auto_file_name(&stamp)), b"auto").unwrap();
        std::fs::write(dir.join(format!("omnia_auto_full_{stamp}.meta.json")), b"{}").unwrap();
    }
    assert_eq!(apply_retention(&dir, 7), 2);
    let copies: Vec<String> = auto_copies(&dir).iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
    assert_eq!(copies.len(), 7);
    assert_eq!(copies[0], "omnia_auto_full_20261109_023000.zip");
    assert_eq!(copies[6], "omnia_auto_full_20261103_023000.zip");
    for gone in ["omnia_auto_full_20261101_023000.zip", "omnia_auto_full_20261101_023000.meta.json", "omnia_auto_full_20261102_023000.zip"] {
        assert!(!dir.join(gone).exists(), "{gone}");
    }
    assert!(dir.join("omnia_auto_full_20261103_023000.meta.json").exists());
    for name in MANUAL {
        assert_eq!(std::fs::read(dir.join(name)).unwrap(), b"manual", "{name} must stay");
    }
    assert_eq!(apply_retention(&dir, 7), 0, "nothing more to delete");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_job_writes_a_restorable_copy_and_keeps_manual_backups() {
    let ctx = ctx("run").await;
    let dir = crate::system_routes::backup_dir(&ctx);
    std::fs::create_dir_all(&dir).unwrap();
    for name in MANUAL {
        std::fs::write(dir.join(name), b"manual").unwrap();
    }
    // nine older automatic copies; keep 3
    for d in 1..=9 {
        std::fs::write(dir.join(auto_file_name(&format!("202001{d:02}_023000"))), b"old").unwrap();
    }
    save_setting(&ctx, KEEP_KEY, "3").await.unwrap();

    assert!(tick(&ctx, at("2026-11-12", 2, 29)).await.is_none(), "not yet due");
    let result = tick(&ctx, at("2026-11-12", 2, 30)).await.expect("due at 02:30");
    assert_eq!(result["status"], "ok", "{result}");
    assert_eq!(result["removed"], 7);
    let file = result["file"].as_str().unwrap().to_string();
    assert!(is_auto_copy(&file), "{file}");
    let copies = auto_copies(&dir);
    assert_eq!(copies.len(), 3);
    assert_eq!(copies[0].file_name().unwrap().to_string_lossy(), file, "the new copy is the newest");
    for name in MANUAL {
        assert_eq!(std::fs::read(dir.join(name)).unwrap(), b"manual", "{name} must stay");
    }
    // the copy is a full backup the restore test accepts
    let newest = crate::restore_test::check::newest_backup(&dir).expect("a restorable backup");
    assert_eq!(newest.name, file);
    // the compliance evidence sees a fresh backup
    assert!(crate::compliance::evidence::newest_backup(&dir).is_some());
    // and the Server page's restore rehearsal reads the database inside the zip
    let response = crate::server_actions_routes::test_backup_restore(axum::extract::State(ctx.clone())).await;
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let rehearsal: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!((rehearsal["status"].as_str(), rehearsal["backup_tested"].as_str()), (Some("success"), Some(file.as_str())), "{rehearsal}");
    // once a day
    assert!(tick(&ctx, at("2026-11-12", 23, 0)).await.is_none());
    assert_eq!(last_result(&ctx).await["status"], "ok");
    let shown = status(&ctx).await;
    assert_eq!(shown["keep"], 3);
    assert_eq!(shown["copies"].as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn switched_off_the_job_writes_nothing() {
    let ctx = ctx("off").await;
    save_setting(&ctx, ENABLED_KEY, "0").await.unwrap();
    assert!(tick(&ctx, at("2026-11-12", 3, 0)).await.is_none());
    assert!(auto_copies(&crate::system_routes::backup_dir(&ctx)).is_empty());
    assert_eq!(last_result(&ctx).await, Value::Null);
    let shown = status(&ctx).await;
    assert_eq!(shown["enabled"], false);
    assert_eq!(shown["next_run_at"], Value::Null);
}

#[tokio::test]
async fn defaults_are_on_at_two_thirty_keeping_seven() {
    let ctx = ctx("defaults").await;
    assert_eq!(Settings::load(&ctx).await, Settings { enabled: true, hour: 2, minute: 30, keep: 7 });
}
