// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Restore into a temporary copy only, refusal on low disk, failures recorded and seen by the ACN
//! pack, the schedule settings.

use super::check::{self, BackupFile};
use super::routes::{parse_update, Update};
use super::store::{self, Status, Trigger};
use crate::compliance::evidence::{self, State};
use crate::context::AppContext;
use sqlx::{ConnectOptions, Connection};
use std::io::Write;
use std::path::{Path, PathBuf};

const GB: u64 = 1 << 30;

fn temp_root(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("omnia-restoretest-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

const OMNIA_TABLES: [&str; 4] = [
    "CREATE TABLE IF NOT EXISTS system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)",
    "INSERT INTO users (username, password, role) VALUES ('admin', 'hash', 'Administrator'), ('w', 'hash', 'Worker')",
    "INSERT INTO system_settings VALUES ('a', '1')",
];

async fn sqlite_file(path: &Path, statements: &[&str]) {
    let mut conn = sqlx::sqlite::SqliteConnectOptions::new().filename(path).create_if_missing(true).connect().await.unwrap();
    for statement in statements {
        sqlx::query(statement).execute(&mut conn).await.unwrap();
    }
    conn.close().await.unwrap();
}

fn backup_file(path: &Path) -> BackupFile {
    BackupFile { path: path.into(), name: path.file_name().unwrap().to_string_lossy().into(), at: 0.0, bytes: std::fs::metadata(path).unwrap().len() }
}

fn zip_of(db: &Path, target: &Path) {
    let mut zip = zip::ZipWriter::new(std::fs::File::create(target).unwrap());
    let options = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    zip.start_file("omnia_database.db", options).unwrap();
    zip.write_all(&std::fs::read(db).unwrap()).unwrap();
    zip.start_file("MANIFEST.txt", options).unwrap();
    zip.write_all(b"m").unwrap();
    zip.finish().unwrap();
}

#[test]
fn only_db_and_zip_backups_are_candidates_newest_first() {
    let dir = temp_root("pick");
    assert!(check::newest_backup(&dir).is_none());
    for (name, age) in [
        ("omnia_backup_full_1.db", 300),
        ("omnia_archive_full_2.zip", 200),
        ("omnia_dump_full_3.sql", 10),
        ("omnia_backup_full_2.meta.json", 10),
        ("omnia_database_snapshot_4.db", 10),
        ("omnia_test_restore_sandbox.db", 10),
        ("other.db", 10),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, b"x").unwrap();
        let at = std::time::SystemTime::now() - std::time::Duration::from_secs(age);
        std::fs::File::options().write(true).open(&path).unwrap().set_modified(at).unwrap();
    }
    assert_eq!(check::newest_backup(&dir).unwrap().name, "omnia_archive_full_2.zip");
    assert!(check::restorable("omnia_safety_prerollback_1.db"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn twice_the_database_size_must_be_free() {
    assert!(check::enough_space(2 * GB, GB));
    assert!(!check::enough_space(2 * GB - 1, GB));
    assert!(check::enough_space(0, 0));
    assert!(!check::enough_space(u64::MAX - 1, u64::MAX));
}

#[tokio::test]
async fn a_good_backup_is_restored_into_a_temporary_copy_and_removed() {
    let root = temp_root("good");
    let backup = root.join("omnia_backup_full_1.db");
    sqlite_file(&backup, &OMNIA_TABLES).await;
    let before = std::fs::read(&backup).unwrap();
    let work = root.join(check::WORK_DIR);

    let outcome = check::test_backup(Some(&backup_file(&backup)), &work, 0, Some(10 * GB), 2048).await;
    assert_eq!(outcome.status, Status::Ok, "{outcome:?}");
    assert_eq!((outcome.tables, outcome.rows), (2, 3));
    assert!(!work.exists(), "the temporary copy is deleted");
    assert_eq!(std::fs::read(&backup).unwrap(), before, "the backup itself is never modified");

    let bundle = root.join("omnia_archive_full_2.zip");
    zip_of(&backup, &bundle);
    let outcome = check::test_backup(Some(&backup_file(&bundle)), &work, 0, Some(10 * GB), 2048).await;
    assert_eq!(outcome.status, Status::Ok, "{outcome:?}");
    assert!(!work.exists());
    std::fs::remove_dir_all(&root).unwrap();
}

#[tokio::test]
async fn low_disk_space_refuses_before_copying() {
    let root = temp_root("disk");
    let backup = root.join("omnia_backup_full_1.db");
    sqlite_file(&backup, &OMNIA_TABLES).await;
    let size = std::fs::metadata(&backup).unwrap().len();
    let work = root.join(check::WORK_DIR);

    let outcome = check::test_backup(Some(&backup_file(&backup)), &work, 0, Some(2 * size - 1), 2048).await;
    assert_eq!((outcome.status, outcome.reason), (Status::Refused, "low_disk"));
    assert!(!work.exists(), "nothing written");
    // the live database counts when it is the bigger one
    let outcome = check::test_backup(Some(&backup_file(&backup)), &work, GB, Some(GB), 2048).await;
    assert_eq!(outcome.status, Status::Refused);
    let outcome = check::test_backup(Some(&backup_file(&backup)), &work, 0, None, 2048).await;
    assert_eq!((outcome.status, outcome.reason), (Status::Refused, "disk_unknown"));
    let outcome = check::test_backup(None, &work, 0, Some(GB), 2048).await;
    assert_eq!(outcome.status, Status::NoBackup);
    std::fs::remove_dir_all(&root).unwrap();
}

#[tokio::test]
async fn broken_or_foreign_backups_fail() {
    let root = temp_root("bad");
    let work = root.join(check::WORK_DIR);
    let garbage = root.join("omnia_backup_full_1.db");
    std::fs::write(&garbage, vec![7u8; 8192]).unwrap();
    let outcome = check::test_backup(Some(&backup_file(&garbage)), &work, 0, Some(GB), 2048).await;
    assert_eq!(outcome.status, Status::Failed, "{outcome:?}");
    assert!(!work.exists());

    let foreign = root.join("omnia_backup_full_2.db");
    sqlite_file(&foreign, &["CREATE TABLE t (x INTEGER)", "INSERT INTO t VALUES (1)"]).await;
    let outcome = check::test_backup(Some(&backup_file(&foreign)), &work, 0, Some(GB), 2048).await;
    assert_eq!((outcome.status, outcome.reason), (Status::Failed, "not_omnia"), "{outcome:?}");

    // pages overwritten in the middle of a real database
    let corrupt = root.join("omnia_backup_full_3.db");
    let mut statements = OMNIA_TABLES.to_vec();
    statements.push("CREATE TABLE big (id INTEGER PRIMARY KEY, v TEXT)");
    statements.push("CREATE INDEX big_v ON big(v)");
    statements.push("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3000) INSERT INTO big (v) SELECT hex(randomblob(20)) FROM n");
    sqlite_file(&corrupt, &statements).await;
    let mut bytes = std::fs::read(&corrupt).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle..middle + 4096].fill(0x5a);
    std::fs::write(&corrupt, bytes).unwrap();
    let outcome = check::test_backup(Some(&backup_file(&corrupt)), &work, 0, Some(GB), 2048).await;
    assert_eq!(outcome.status, Status::Failed, "{outcome:?}");
    assert!(outcome.detail.chars().count() <= 300);

    let empty_zip = root.join("omnia_archive_full_4.zip");
    let mut zip = zip::ZipWriter::new(std::fs::File::create(&empty_zip).unwrap());
    zip.start_file("notes.txt", zip::write::SimpleFileOptions::default()).unwrap();
    zip.finish().unwrap();
    let outcome = check::test_backup(Some(&backup_file(&empty_zip)), &work, 0, Some(GB), 2048).await;
    assert_eq!((outcome.status, outcome.reason), (Status::Failed, "restore_failed"));
    assert!(!work.exists());
    std::fs::remove_dir_all(&root).unwrap();
}

async fn ctx(name: &str) -> AppContext {
    let root = temp_root(name);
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
    for sql in OMNIA_TABLES {
        sqlx::query(sql).execute(&ctx.pool).await.unwrap();
    }
    ctx
}

fn restore_state(items: &[evidence::Evidence]) -> (State, serde_json::Value) {
    let item = items.iter().find(|e| e.id == evidence::RESTORE_TEST).unwrap();
    (item.state, serde_json::Value::Object(item.facts.clone()))
}

#[tokio::test]
async fn results_are_recorded_and_reach_the_acn_pack() {
    let ctx = ctx("record").await;
    let live_before = std::fs::read(&ctx.settings.db_path).unwrap();
    assert_eq!(restore_state(&evidence::gather(&ctx).await).0, State::Missing);

    // no backup yet: a failure, recorded
    check::run_and_record(&ctx, Trigger::Scheduled).await.unwrap();
    let rows = store::recent(&ctx.pool, 10).await.unwrap();
    assert_eq!((rows[0].status.as_str(), rows[0].run_by.as_str()), ("no_backup", "scheduled"));
    assert_eq!(restore_state(&evidence::gather(&ctx).await).0, State::Missing);

    // a backup of the live database: the test passes and is evidence
    let backups = crate::system_routes::backup_dir(&ctx);
    std::fs::create_dir_all(&backups).unwrap();
    crate::sqlite_backup::copy_database(&ctx.settings.db_path, &backups.join("omnia_backup_full_1.db")).await.unwrap();
    check::run_and_record(&ctx, Trigger::Manual).await.unwrap();
    let latest = &store::recent(&ctx.pool, 1).await.unwrap()[0];
    assert_eq!((latest.status.as_str(), latest.backup_name.as_deref()), ("ok", Some("omnia_backup_full_1.db")));
    assert!(latest.table_count >= 2);
    let (state, facts) = restore_state(&evidence::gather(&ctx).await);
    assert_eq!(state, State::Found);
    assert_eq!(facts["ok"], true);
    assert!(!ctx.settings.db_path.parent().unwrap().join(check::WORK_DIR).exists());

    // a newer manual rehearsal that failed outranks it, and a newer passing test outranks that
    evidence::record_restore_test(&ctx.pool, false).await;
    assert_eq!(restore_state(&evidence::gather(&ctx).await).0, State::Missing);
    check::run_and_record(&ctx, Trigger::Manual).await.unwrap();
    assert_eq!(restore_state(&evidence::gather(&ctx).await).0, State::Found);

    // the live database was only read
    assert!(std::fs::read(&ctx.settings.db_path).unwrap().len() >= live_before.len());
    let admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users").fetch_one(&ctx.pool).await.unwrap();
    assert_eq!(admins, 2);
}

#[tokio::test]
async fn history_is_capped() {
    let ctx = ctx("cap").await;
    for _ in 0..(super::MAX_ROWS + 5) {
        check::run_and_record(&ctx, Trigger::Scheduled).await.unwrap();
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM restore_tests").fetch_one(&ctx.pool).await.unwrap();
    assert_eq!(count, super::MAX_ROWS);
}

#[tokio::test]
async fn the_weekly_job_waits_for_the_admin_switch() {
    let ctx = ctx("job").await;
    assert!(!super::admin_enabled(&ctx).await);
    assert_eq!((super::JOB.run)(ctx.clone()).await, Ok(None));
    assert!(store::recent(&ctx.pool, 1).await.unwrap().is_empty());
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, '1')").bind(super::ENABLED_KEY).execute(&ctx.pool).await.unwrap();
    assert!(matches!((super::JOB.run)(ctx.clone()).await, Ok(Some(_))));
    assert_eq!(store::recent(&ctx.pool, 1).await.unwrap()[0].run_by, "scheduled");
}

#[test]
fn settings_accept_only_valid_values() {
    assert_eq!(parse_update(br#"{"enabled": true, "weekday": 7, "hour": 0}"#), Ok(Update { enabled: Some(true), weekday: Some(7), hour: Some(0) }));
    assert_eq!(parse_update(br#"{"hour": 23}"#), Ok(Update { hour: Some(23), ..Update::default() }));
    assert_eq!(parse_update(b"{}"), Ok(Update::default()));
    for bad in [
        &br#"{"enabled": 1}"#[..],
        br#"{"weekday": 0}"#,
        br#"{"weekday": 8}"#,
        br#"{"hour": 24}"#,
        br#"{"hour": -1}"#,
        br#"{"hour": 2.5}"#,
        br#"{"hour": "3"}"#,
        br#"{"other": 1}"#,
        b"[1]",
        b"nope",
    ] {
        assert!(parse_update(bad).is_err(), "{}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn the_alert_names_the_backup_and_the_reason() {
    let backup = BackupFile { path: "x".into(), name: "omnia_backup_full_1.db".into(), at: 0.0, bytes: 1 };
    let outcome = check::Outcome { status: Status::Failed, reason: "integrity", detail: "page 3 broken".into(), tables: 0, rows: 0 };
    let text = check::alert_details(Trigger::Scheduled, Some(&backup), &outcome);
    assert_eq!(text, "Backup restore test (scheduled) did not pass: failed (integrity). Backup: omnia_backup_full_1.db. page 3 broken");
}
