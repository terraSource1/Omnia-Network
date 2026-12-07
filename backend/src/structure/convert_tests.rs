// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Conversion part 1 (session 4p) on a database of the older shape: same ids, right sites,
//! labels and order, empty floors and buildings as rooms, placements and Local views unchanged,
//! marker and report, nothing converted without a backup or with an orphan zone.

use super::convert::{self, Outcome};
use super::scope::Scope;
use super::store::{self, DeviceKind};
use super::tree::device_filter;
use sqlx::SqlitePool;
use std::path::PathBuf;

/// The tables exactly as sessions 10 to 4o created them, plus the inventory.
const LEGACY: &str = "\
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'Worker', \
 scope TEXT DEFAULT 'Global', assigned_location TEXT DEFAULT '', assigned_department TEXT DEFAULT '');
CREATE TABLE Asset_Hardware (ID INTEGER PRIMARY KEY AUTOINCREMENT, Nome TEXT NOT NULL, Tipo_Dispositivo TEXT NOT NULL DEFAULT 'PC', Reparto TEXT, \
 MAC_Address TEXT UNIQUE NOT NULL, IP_Address TEXT NOT NULL DEFAULT '', Stato_Connessione TEXT DEFAULT 'Connesso');
CREATE TABLE ot_assets (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, ip TEXT, mac TEXT, role TEXT);
CREATE TABLE structure_sites (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, \
 legacy_location TEXT NOT NULL DEFAULT '', sort_order INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, updated_at REAL NOT NULL, updated_by TEXT NOT NULL DEFAULT '', \
 UNIQUE (name COLLATE NOCASE));
CREATE TABLE structure_buildings (id INTEGER PRIMARY KEY AUTOINCREMENT, site_id INTEGER NOT NULL, name TEXT NOT NULL, \
 sort_order INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, updated_at REAL NOT NULL, updated_by TEXT NOT NULL DEFAULT '', UNIQUE (site_id, name COLLATE NOCASE));
CREATE TABLE structure_floors (id INTEGER PRIMARY KEY AUTOINCREMENT, building_id INTEGER NOT NULL, name TEXT NOT NULL, \
 level INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, updated_at REAL NOT NULL, updated_by TEXT NOT NULL DEFAULT '', \
 UNIQUE (building_id, name COLLATE NOCASE));
CREATE TABLE structure_zones (id INTEGER PRIMARY KEY AUTOINCREMENT, floor_id INTEGER NOT NULL, name TEXT NOT NULL, \
 department TEXT NOT NULL DEFAULT '', sort_order INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, updated_at REAL NOT NULL, updated_by TEXT NOT NULL DEFAULT '', \
 UNIQUE (floor_id, name COLLATE NOCASE));
CREATE TABLE structure_device_zones (kind TEXT NOT NULL, device_id INTEGER NOT NULL, zone_id INTEGER NOT NULL, \
 assigned_at REAL NOT NULL, assigned_by TEXT NOT NULL DEFAULT '', PRIMARY KEY (kind, device_id));";

/// Two sites (Hannover "HAN" and Berlin) and a third without buildings; Hannover has the
/// buildings "Hall 1" (floors Basement -1, Ground 0, Roof 5 without zones), "Annex" (First 1) and
/// "Empty" (no floor); Berlin "Office" (Second 2, manual zone order). Zones with and without a
/// department, zone 10 deleted (sequence 10), hardware and OT placed and unplaced, Local users.
const FIXTURE: &str = "\
INSERT INTO structure_sites (id, name, legacy_location, created_at, updated_at) VALUES (1, 'Hannover', 'HAN', 1, 1), (2, 'Berlin', '', 1, 1), (3, 'Spare', '', 1, 1);
INSERT INTO structure_buildings (id, site_id, name, created_at, updated_at) VALUES (1, 1, 'Hall 1', 1, 1), (2, 1, 'Annex', 1, 1), (3, 1, 'Empty', 1, 1), (4, 2, 'Office', 1, 1);
INSERT INTO structure_floors (id, building_id, name, level, created_at, updated_at) VALUES (1, 1, 'Ground', 0, 1, 1), (2, 1, 'Basement', -1, 1, 1), \
 (3, 1, 'Roof', 5, 1, 1), (4, 2, 'First', 1, 1, 1), (5, 4, 'Second', 2, 1, 1);
INSERT INTO structure_zones (id, floor_id, name, department, sort_order, created_at, updated_at, updated_by) VALUES \
 (1, 1, 'Dock', 'Logistica', 0, 1, 2, 'anna'), (2, 1, 'Office', 'Amministrazione', 0, 1, 1, ''), (3, 2, 'Store', '', 0, 1, 1, ''), \
 (4, 4, 'Lab', 'Logistica', 0, 1, 1, ''), (5, 5, 'Desk', '', 2, 1, 1, ''), (6, 5, 'Corner', 'Logistica', 1, 1, 1, ''), (10, 5, 'Gone', '', 0, 1, 1, '');
DELETE FROM structure_zones WHERE id = 10;
INSERT INTO Asset_Hardware (ID, Nome, Reparto, MAC_Address) VALUES (1, 'dock', 'Logistica', 'm1'), (2, 'office', 'Amministrazione', 'm2'), (3, 'store', '', 'm3'), \
 (4, 'lab', 'Logistica', 'm4'), (5, 'desk', '', 'm5'), (6, 'corner', 'Logistica', 'm6'), (7, 'loose-adm', 'Amministrazione', 'm7'), (8, 'loose-log', 'Logistica', 'm8'), \
 (9, 'loose-none', '', 'm9'), (10, 'loose-mag', 'Magazzino', 'm10');
INSERT INTO ot_assets (id, name) VALUES (1, 'plc-dock'), (2, 'plc-desk'), (3, 'plc-loose');
INSERT INTO structure_device_zones (kind, device_id, zone_id, assigned_at, assigned_by) VALUES ('hardware', 1, 1, 0, 'anna'), ('hardware', 2, 2, 0, ''), \
 ('hardware', 3, 3, 0, ''), ('hardware', 4, 4, 0, ''), ('hardware', 5, 5, 0, ''), ('hardware', 6, 6, 0, ''), ('ot', 1, 1, 0, ''), ('ot', 2, 5, 0, '');
INSERT INTO users (username, password, role, scope, assigned_location, assigned_department) VALUES \
 ('w1', 'x', 'Worker', 'Local', 'HAN', 'Logistica'), ('w2', 'x', 'Viewer', 'Local', 'hannover', 'Tutti'), ('w3', 'x', 'Manager', 'Local', 'Berlin', 'logistica'), \
 ('w4', 'x', 'Worker', 'Local', 'Paris', ''), ('g', 'x', 'Worker', 'Global', 'HAN', ''), ('boss', 'x', 'Administrator', 'Local', 'HAN', '');";

struct Db {
    pool: SqlitePool,
    dir: PathBuf,
}

async fn legacy_db(name: &str, extra: &str) -> Db {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("omnia-convert-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pool = crate::db::open(&dir.join("test.db")).await.unwrap();
    sqlx::raw_sql(LEGACY).execute(&pool).await.unwrap();
    sqlx::raw_sql(FIXTURE).execute(&pool).await.unwrap();
    if !extra.is_empty() {
        sqlx::raw_sql(extra).execute(&pool).await.unwrap();
    }
    Db { pool, dir }
}

/// Every Local view the users of the fixture have (and a few made up), as (scope, hardware ids, OT ids).
async fn views(pool: &SqlitePool) -> Vec<(String, Vec<i64>, Vec<i64>)> {
    let mut out = Vec::new();
    for (location, department) in [("HAN", "Logistica"), ("hannover", ""), ("Berlin", "logistica"), ("Berlin", ""), ("Paris", ""), ("Spare", ""), ("HAN", "Amministrazione"), ("HAN", "IT")] {
        let scope = Scope::from_user("Worker", Some("Local"), Some(location), Some(department));
        let hw = ids(pool, &scope, DeviceKind::Hardware).await;
        let ot = ids(pool, &scope, DeviceKind::Ot).await;
        out.push((format!("{location}/{department}"), hw, ot));
    }
    out
}

async fn ids(pool: &SqlitePool, scope: &Scope, kind: DeviceKind) -> Vec<i64> {
    let (table, id) = kind.source();
    let (cond, binds) = device_filter(scope, kind, &format!("x.{id}")).unwrap();
    let sql = format!("SELECT x.{id} FROM {table} x WHERE {cond} ORDER BY x.{id}");
    let mut q = sqlx::query_scalar::<_, i64>(&sql);
    for b in binds {
        q = q.bind(b);
    }
    q.fetch_all(pool).await.unwrap()
}

async fn rooms(pool: &SqlitePool) -> Vec<(i64, i64, String, String, String, i64)> {
    sqlx::query_as("SELECT id, site_id, name, label, department, sort_order FROM structure_zones ORDER BY site_id, sort_order, id").fetch_all(pool).await.unwrap()
}

async fn setting(pool: &SqlitePool, key: &str) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(key).fetch_optional(pool).await.unwrap()
}

async fn placements(pool: &SqlitePool) -> Vec<(String, i64, i64, String)> {
    sqlx::query_as("SELECT kind, device_id, zone_id, assigned_by FROM structure_device_zones ORDER BY kind, device_id").fetch_all(pool).await.unwrap()
}

#[tokio::test]
async fn the_older_shape_stays_pending_until_converted_and_keeps_working() {
    let db = legacy_db("pending", "").await;
    store::ensure_tables(&db.pool).await.unwrap();
    assert!(convert::is_pending(&db.pool).await.unwrap());
    assert_eq!(setting(&db.pool, convert::MARKER_KEY).await, None);
    // the filter reads the older levels through the view meanwhile
    let before = views(&db.pool).await;
    assert_eq!(before[0], ("HAN/Logistica".into(), vec![1, 3, 4, 7], vec![1]));
    assert!(!before.iter().all(|v| v.1.is_empty()));
}

#[tokio::test]
async fn conversion_keeps_ids_sites_placements_and_what_local_users_see() {
    let db = legacy_db("convert", "").await;
    store::ensure_tables(&db.pool).await.unwrap();
    let before = views(&db.pool).await;
    let placed_before = placements(&db.pool).await;
    let backups = db.dir.join("backups");

    let Outcome::Converted(report) = convert::run(&db.pool, Some(&backups)).await.unwrap() else { panic!("not converted") };
    assert!(!convert::is_pending(&db.pool).await.unwrap());

    // same ids, the site of their building, "building · floor" labels, the old tree's order;
    // the empty building and the empty floor are empty rooms with new ids above the old sequence
    let got = rooms(&db.pool).await;
    let want: Vec<(i64, i64, &str, &str, &str, i64)> = vec![
        (4, 1, "Lab", "Annex · First", "Logistica", 1),
        (11, 1, "Empty", "", "", 2),
        (3, 1, "Store", "Hall 1 · Basement", "", 3),
        (1, 1, "Dock", "Hall 1 · Ground", "Logistica", 4),
        (2, 1, "Office", "Hall 1 · Ground", "Amministrazione", 5),
        (12, 1, "Roof", "Hall 1", "", 6),
        (6, 2, "Corner", "Office · Second", "Logistica", 1),
        (5, 2, "Desk", "Office · Second", "", 2),
    ];
    let got_ref: Vec<(i64, i64, &str, &str, &str, i64)> = got.iter().map(|r| (r.0, r.1, r.2.as_str(), r.3.as_str(), r.4.as_str(), r.5)).collect();
    assert_eq!(got_ref, want);
    let (floor, by, updated): (Option<i64>, String, f64) = sqlx::query_as("SELECT floor_id, updated_by, updated_at FROM structure_zones WHERE id = 1").fetch_one(&db.pool).await.unwrap();
    assert_eq!((floor, by.as_str(), updated), (Some(1), "anna", 2.0), "history columns are copied");

    // placements and every Local view are untouched
    assert_eq!(placements(&db.pool).await, placed_before);
    assert_eq!(views(&db.pool).await, before);

    // the report, the marker and the backup copy
    assert_eq!((report.sites, report.rooms, report.zones_converted), (3, 8, 6));
    assert_eq!((report.empty_floors_converted, report.empty_buildings_converted), (1, 1));
    assert_eq!((report.buildings, report.floors, report.labels), (4, 5, 5));
    assert!(report.skipped.is_empty() && report.renamed.is_empty());
    assert_eq!(report.placements, 8);
    assert!(report.views_checked >= 4, "{report:?}");
    let backup = report.backup.clone().expect("a copy first");
    assert!(backup.starts_with("before-4p-") && backups.join(&backup).is_file());
    let copy = crate::db::open(&backups.join(&backup)).await.unwrap();
    let old_cols: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pragma_table_info('structure_zones') WHERE name = 'floor_id'").fetch_one(&copy).await.unwrap();
    let old_zones: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM structure_zones").fetch_one(&copy).await.unwrap();
    assert_eq!((old_cols, old_zones), (1, 6), "the copy holds the older shape");
    assert_eq!(setting(&db.pool, convert::MARKER_KEY).await.as_deref(), Some("done"));
    let stored: serde_json::Value = serde_json::from_str(&setting(&db.pool, convert::REPORT_KEY).await.unwrap()).unwrap();
    assert_eq!(stored["rooms"], 8);
    assert_eq!(convert::report(&db.pool).await.unwrap(), Some(stored));

    // the id sequence went on from the deleted zone 10; a new room takes 13
    let seq: i64 = sqlx::query_scalar("SELECT seq FROM sqlite_sequence WHERE name = 'structure_zones'").fetch_one(&db.pool).await.unwrap();
    assert_eq!(seq, 12);
    let new = store::create(&db.pool, store::Node::Zone, Some(2), &store::Draft::room("New", "", ""), "t", false).await.unwrap();
    assert_eq!(new, 13);

    // a second run and a later first use are no-ops
    assert_eq!(convert::run(&db.pool, Some(&backups)).await.unwrap(), Outcome::AlreadyDone);
    store::ensure_tables(&db.pool).await.unwrap();
    assert_eq!(rooms(&db.pool).await.len(), 9);
    // (opening the copy above added its -wal/-shm files next to it)
    let copies = std::fs::read_dir(&backups).unwrap().filter(|e| e.as_ref().is_ok_and(|e| e.file_name().to_string_lossy().ends_with(".db"))).count();
    assert_eq!(copies, 1, "no second copy");
    // the older levels stay as read-only history
    let floors: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM structure_floors").fetch_one(&db.pool).await.unwrap();
    assert_eq!(floors, 5);
}

#[tokio::test]
async fn without_a_backup_nothing_is_converted() {
    let db = legacy_db("no-backup", "").await;
    store::ensure_tables(&db.pool).await.unwrap();
    let before = views(&db.pool).await;
    // the backups "folder" is a file: the copy cannot be written
    let blocked = db.dir.join("blocked");
    std::fs::write(&blocked, b"x").unwrap();
    assert!(matches!(convert::run(&db.pool, Some(&blocked)).await.unwrap(), Outcome::BackupFailed(_)));
    assert!(matches!(convert::run(&db.pool, None).await.unwrap(), Outcome::BackupFailed(_)));
    assert!(convert::is_pending(&db.pool).await.unwrap());
    assert_eq!(setting(&db.pool, convert::MARKER_KEY).await, None);
    // Local users keep seeing what they saw
    store::ensure_tables(&db.pool).await.unwrap();
    assert_eq!(views(&db.pool).await, before);
    // the next start converts
    assert!(matches!(convert::run(&db.pool, Some(&db.dir.join("backups"))).await.unwrap(), Outcome::Converted(_)));
    assert_eq!(views(&db.pool).await, before);
}

#[tokio::test]
async fn an_orphan_zone_rolls_everything_back() {
    let db = legacy_db("orphan", "INSERT INTO structure_zones (id, floor_id, name, created_at, updated_at) VALUES (7, 99, 'Lost', 1, 1);").await;
    store::ensure_tables(&db.pool).await.unwrap();
    let before = views(&db.pool).await;
    let Outcome::Refused(reason) = convert::run(&db.pool, Some(&db.dir.join("backups"))).await.unwrap() else { panic!("converted with an orphan") };
    assert!(reason.contains("[7]"), "{reason}");
    assert!(convert::is_pending(&db.pool).await.unwrap());
    assert_eq!(setting(&db.pool, convert::MARKER_KEY).await, None);
    let zones: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM structure_zones").fetch_one(&db.pool).await.unwrap();
    assert_eq!(zones, 7);
    let v2: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE name = 'structure_zones_v2'").fetch_one(&db.pool).await.unwrap();
    assert_eq!(v2, 0);
    // the view of the older levels is back with the rollback
    assert_eq!(views(&db.pool).await, before);
}

#[tokio::test]
async fn clashing_labels_rename_a_zone_and_report_it() {
    // "A · B" + "C" and "A" + "B · C" give the same label; an empty floor named like a room clashes too
    let extra = "\
INSERT INTO structure_buildings (id, site_id, name, created_at, updated_at) VALUES (5, 2, 'A · B', 1, 1), (6, 2, 'A', 1, 1);
INSERT INTO structure_floors (id, building_id, name, level, created_at, updated_at) VALUES (6, 5, 'C', 0, 1, 1), (7, 6, 'B · C', 0, 1, 1), (8, 6, 'Twin', 0, 1, 1);
INSERT INTO structure_zones (id, floor_id, name, created_at, updated_at) VALUES (20, 6, 'Z', 1, 1), (21, 7, 'Z', 1, 1);
INSERT INTO structure_buildings (id, site_id, name, created_at, updated_at) VALUES (7, 2, 'Twin', 1, 1), (8, 2, 'X', 1, 1), (9, 2, 'X · Y', 1, 1);
INSERT INTO structure_floors (id, building_id, name, level, created_at, updated_at) VALUES (9, 8, 'Y', 0, 1, 1), (10, 9, 'W', 0, 1, 1);
INSERT INTO structure_zones (id, floor_id, name, created_at, updated_at) VALUES (22, 9, 'W', 1, 1);";
    let db = legacy_db("clash", extra).await;
    store::ensure_tables(&db.pool).await.unwrap();
    let before = views(&db.pool).await;
    let Outcome::Converted(report) = convert::run(&db.pool, Some(&db.dir.join("backups"))).await.unwrap() else { panic!("not converted") };
    assert_eq!(report.renamed.len(), 1, "{report:?}");
    // building "A" comes first in the old order, so its zone 21 keeps the name
    assert_eq!(report.renamed[0].renamed_to.as_deref(), Some("Z (#20)"));
    let names: Vec<String> = sqlx::query_scalar("SELECT name FROM structure_zones WHERE id IN (20, 21) ORDER BY id").fetch_all(&db.pool).await.unwrap();
    assert_eq!(names, ["Z (#20)", "Z"]);
    // the empty floor "W" of "X · Y" would be the room "W" of label "X · Y", which zone 22 is: left out
    // and listed; the empty floor "Twin" of "A" (label "A") and the empty building "Twin" do not clash
    assert_eq!(report.skipped.iter().map(|n| (n.id, n.name.as_str(), n.label.as_str())).collect::<Vec<_>>(), [(10, "W", "X · Y")]);
    assert_eq!(report.empty_floors_converted, 2);
    assert_eq!(report.empty_buildings_converted, 2);
    assert_eq!(views(&db.pool).await, before);
}

#[tokio::test]
async fn an_empty_older_shape_converts_without_a_backup_and_keeps_the_sequence() {
    let db = legacy_db("empty", "DELETE FROM structure_device_zones; DELETE FROM structure_zones; DELETE FROM structure_floors; DELETE FROM structure_buildings;").await;
    store::ensure_tables(&db.pool).await.unwrap();
    assert!(!convert::is_pending(&db.pool).await.unwrap());
    assert_eq!(setting(&db.pool, convert::MARKER_KEY).await.as_deref(), Some("done"));
    let seq: i64 = sqlx::query_scalar("SELECT seq FROM sqlite_sequence WHERE name = 'structure_zones'").fetch_one(&db.pool).await.unwrap();
    assert_eq!(seq, 10, "a deleted zone id is never used again");
    assert!(!db.dir.join("backups").exists());
}
