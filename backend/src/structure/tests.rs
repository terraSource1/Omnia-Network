// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Validation, caps, scope rules, placements and the tree of places and rooms.

use super::moves::{move_node, Move};
use super::scope::{Scope, ScopeKind};
use super::store::{self, caps, DeviceKind, Draft, Node, WriteError, ZoneDevices};
use super::tree::{device_filter, site_devices, tree, unplaced_devices, zone_devices, Status};
use serde_json::json;
use sqlx::SqlitePool;

pub(super) async fn pool(name: &str) -> SqlitePool {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("omnia-structure-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let pool = crate::db::open(&root.join("test.db")).await.unwrap();
    sqlx::raw_sql(
        "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'Worker', \
         scope TEXT DEFAULT 'Global', assigned_location TEXT DEFAULT 'Hannover', assigned_department TEXT DEFAULT 'Logistica');
         CREATE TABLE warehouses (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, city TEXT NOT NULL);
         CREATE TABLE Asset_Hardware (ID INTEGER PRIMARY KEY AUTOINCREMENT, Nome TEXT NOT NULL, Tipo_Dispositivo TEXT NOT NULL, Reparto TEXT NOT NULL, \
         MAC_Address TEXT UNIQUE NOT NULL, IP_Address TEXT NOT NULL, Stato_Connessione TEXT DEFAULT 'Connesso');",
    )
    .execute(&pool)
    .await
    .unwrap();
    store::ensure_tables(&pool).await.unwrap();
    pool
}

fn body(v: serde_json::Value) -> Vec<u8> {
    v.to_string().into_bytes()
}

async fn device(pool: &SqlitePool, name: &str, dept: &str, state: &str) -> i64 {
    sqlx::query("INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Connessione) VALUES (?, 'PC', ?, ?, '10.0.0.1', ?)")
        .bind(name)
        .bind(dept)
        .bind(format!("AA:{name}"))
        .bind(state)
        .execute(pool)
        .await
        .unwrap()
        .last_insert_rowid()
}

async fn site(pool: &SqlitePool, name: &str, legacy: &str) -> i64 {
    store::create(pool, Node::Site, None, &Draft::site(name, legacy), "t", false).await.unwrap()
}

async fn room(pool: &SqlitePool, site: i64, name: &str, label: &str, department: &str) -> i64 {
    store::create(pool, Node::Zone, Some(site), &Draft::room(name, label, department), "t", false).await.unwrap()
}

/// Site "Hannover" (legacy "HAN") and site "Berlin", rooms in each.
struct Fixture {
    han: i64,
    ber: i64,
    han_logistics: i64,
    han_office: i64,
    berlin_zone: i64,
}

async fn fixture(pool: &SqlitePool) -> Fixture {
    let han = site(pool, "Hannover", "HAN").await;
    let ber = site(pool, "Berlin", "").await;
    let han_logistics = room(pool, han, "Dock", "Hall 1 · Ground", "Logistica").await;
    let han_office = room(pool, han, "Office", "Hall 1 · Ground", "Amministrazione").await;
    let berlin_zone = room(pool, ber, "Desk", "", "").await;
    Fixture { han, ber, han_logistics, han_office, berlin_zone }
}

#[test]
fn drafts_are_validated_per_level() {
    let site = store::parse_draft(Node::Site, &body(json!({ "name": "  Hannover ", "legacy_location": " HAN ", "label": "x" }))).unwrap();
    assert_eq!(site, Draft::site("Hannover", "HAN"));
    assert_eq!(store::parse_draft(Node::Zone, &body(json!({ "name": "Z" }))).unwrap(), Draft::room("Z", "", ""));
    assert_eq!(store::parse_draft(Node::Zone, &body(json!({ "name": "Z", "label": " B · 1 ", "department": "IT", "legacy_location": "x" }))).unwrap(), Draft::room("Z", "B · 1", "IT"));
    // a converted label holds two names: it may be longer than a name
    let long = format!("{} · {}", "b".repeat(store::MAX_NAME_CHARS), "f".repeat(store::MAX_NAME_CHARS));
    assert_eq!(store::parse_draft(Node::Zone, &body(json!({ "name": "Z", "label": long }))).unwrap().label, long);

    let bad = |node, v| store::parse_draft(node, &body(v)).unwrap_err();
    assert_eq!(store::parse_draft(Node::Site, b"[]").unwrap_err(), "bad_json");
    assert_eq!(bad(Node::Site, json!({ "name": "  " })), "name_required");
    assert_eq!(bad(Node::Site, json!({ "name": "x".repeat(store::MAX_NAME_CHARS + 1) })), "too_long");
    assert_eq!(bad(Node::Zone, json!({ "name": "a\nb" })), "bad_text");
    assert_eq!(bad(Node::Zone, json!({ "name": "a", "department": 3 })), "bad_text");
    assert_eq!(bad(Node::Zone, json!({ "name": "a", "label": "x\u{7}" })), "bad_text");
    assert_eq!(bad(Node::Zone, json!({ "name": "a", "label": "x".repeat(store::MAX_LABEL_CHARS + 1) })), "too_long");
}

#[test]
fn scope_rules() {
    assert_eq!(ScopeKind::parse(None), ScopeKind::Global);
    assert_eq!(ScopeKind::parse(Some(" global ")), ScopeKind::Global);
    assert_eq!(ScopeKind::parse(Some("Local")), ScopeKind::Local);
    assert_eq!(ScopeKind::parse(Some("whatever")), ScopeKind::Local);

    let local = Scope::from_user("Worker", Some("Local"), Some(" hannover "), Some("Logistica"));
    assert!(!local.sees_everything());
    assert!(local.sees_site("Hannover Zentrallager", "Hannover"));
    assert!(local.sees_site("HANNOVER", ""));
    assert!(!local.sees_site("Berlin", ""));
    assert!(local.sees_department("logistica"));
    assert!(local.sees_department(""));
    assert!(!local.sees_department("Amministrazione"));

    // an Admin-level role or Global sees everything, whatever the stored scope
    assert!(Scope::from_user("IT Manager", Some("Local"), Some("Hannover"), None).sees_site("Berlin", ""));
    assert!(Scope::from_user("Viewer", Some("Global"), None, Some("X")).sees_department("Y"));
    // Local without a location sees no site; without a department, the whole site
    assert!(!Scope::from_user("Worker", Some("Local"), Some(""), None).sees_site("Hannover", "Hannover"));
    assert!(Scope::from_user("Worker", Some("Local"), Some("Hannover"), Some("")).sees_department("Amministrazione"));
    assert!(!Scope::nobody().sees_site("x", "x"));
}

#[test]
fn caps_are_lower_under_lite() {
    for node in [Node::Site, Node::Zone] {
        let (full, lite) = (caps(node, false), caps(node, true));
        assert!(lite.per_parent < full.per_parent && lite.total < full.total, "{node:?}");
        assert!(full.per_parent <= full.total);
    }
    assert_eq!(caps(Node::Site, false).total, 200);
    assert_eq!((caps(Node::Zone, false).per_parent, caps(Node::Zone, false).total), (1_000, 5_000));
    assert_eq!((caps(Node::Zone, true).per_parent, caps(Node::Zone, true).total), (300, 1_500));
}

#[tokio::test]
async fn a_fresh_database_starts_in_the_rooms_shape() {
    let pool = pool("fresh").await;
    assert!(!super::convert::is_pending(&pool).await.unwrap());
    let marker: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'structure_rooms_v2'").fetch_one(&pool).await.unwrap();
    assert_eq!(marker, "done");
    let view: String = sqlx::query_scalar("SELECT sql FROM sqlite_master WHERE name = 'structure_zone_sites'").fetch_one(&pool).await.unwrap();
    assert!(!view.contains("structure_floors"), "{view}");
    // a second call changes nothing
    store::ensure_tables(&pool).await.unwrap();
}

#[tokio::test]
async fn create_checks_site_duplicates_and_caps() {
    let pool = pool("create").await;
    let main = store::create(&pool, Node::Site, None, &Draft::site("Main", "HQ"), "admin", false).await.unwrap();
    assert!(matches!(store::create(&pool, Node::Site, None, &Draft::site("main", ""), "admin", false).await, Err(WriteError::Duplicate)));
    // the legacy location maps to one site only (empty is free)
    assert!(matches!(store::create(&pool, Node::Site, None, &Draft::site("Other", "hq"), "admin", false).await, Err(WriteError::Duplicate)));
    let second = site(&pool, "Second", "").await;
    assert!(matches!(store::create(&pool, Node::Zone, Some(999), &Draft::room("R", "", ""), "admin", false).await, Err(WriteError::NotFound)));

    // unique per (site, label, name), case-insensitive
    room(&pool, main, "Lab", "Block A · 1", "").await;
    assert!(matches!(store::create(&pool, Node::Zone, Some(main), &Draft::room("LAB", "block a · 1", ""), "admin", false).await, Err(WriteError::Duplicate)));
    room(&pool, main, "Lab", "Block A · 2", "").await;
    room(&pool, main, "Lab", "", "").await;
    room(&pool, second, "Lab", "Block A · 1", "").await;

    let cap = caps(Node::Zone, true).per_parent;
    for i in 0..cap - 3 {
        store::create(&pool, Node::Zone, Some(main), &Draft::room(&format!("Z{i}"), "", ""), "admin", true).await.unwrap();
    }
    assert!(matches!(store::create(&pool, Node::Zone, Some(main), &Draft::room("one more", "", ""), "admin", true).await, Err(WriteError::Full)));
    // without Lite the site has room for more
    store::create(&pool, Node::Zone, Some(main), &Draft::room("one more", "", ""), "admin", false).await.unwrap();
    let by: String = sqlx::query_scalar("SELECT updated_by FROM structure_zones LIMIT 1").fetch_one(&pool).await.unwrap();
    assert_eq!(by, "t");
}

#[tokio::test]
async fn a_new_room_goes_after_the_rooms_of_its_label() {
    let pool = pool("order").await;
    let s = site(&pool, "Plant", "").await;
    let a1 = room(&pool, s, "A1", "Block A", "").await;
    let b1 = room(&pool, s, "B1", "Block B", "").await;
    let a2 = room(&pool, s, "A2", "block a", "").await;
    let free = room(&pool, s, "Free", "", "").await;
    let t = tree(&pool, &Scope::admin()).await.unwrap();
    let ids: Vec<i64> = t.sites[0].zones.iter().map(|z| z.id).collect();
    assert_eq!(ids, [a1, a2, b1, free]);
    assert_eq!(t.sites[0].zones.iter().map(|z| z.sort_order).collect::<Vec<_>>(), [1, 2, 3, 4]);
}

#[tokio::test]
async fn update_and_delete_keep_integrity() {
    let pool = pool("delete").await;
    let f = fixture(&pool).await;
    store::update(&pool, Node::Site, f.han, &Draft::site("Hannover HQ", "Hannover"), "admin").await.unwrap();
    assert!(matches!(store::update(&pool, Node::Site, 999, &Draft::site("x", ""), "admin").await, Err(WriteError::NotFound)));
    assert!(matches!(store::update(&pool, Node::Site, f.han, &Draft::site("berlin", ""), "admin").await, Err(WriteError::Duplicate)));
    store::update(&pool, Node::Zone, f.han_office, &Draft::room("Office", "Annex", "IT"), "admin").await.unwrap();
    let (label, dept): (String, String) = sqlx::query_as("SELECT label, department FROM structure_zones WHERE id = ?").bind(f.han_office).fetch_one(&pool).await.unwrap();
    assert_eq!((label.as_str(), dept.as_str()), ("Annex", "IT"));
    assert!(matches!(store::update(&pool, Node::Zone, f.han_office, &Draft::room("dock", "hall 1 · ground", ""), "admin").await, Err(WriteError::Duplicate)));

    assert!(matches!(store::delete(&pool, Node::Site, f.han, ZoneDevices::Ask).await, Err(WriteError::HasChildren)));
    let d = device(&pool, "pc1", "Logistica", "Connesso").await;
    store::assign(&pool, DeviceKind::Hardware, d, Some(f.han_logistics), "admin").await.unwrap();
    assert!(matches!(store::delete(&pool, Node::Zone, f.han_logistics, ZoneDevices::Ask).await, Err(WriteError::HasDevices)), "a room with devices asks first");
    store::delete(&pool, Node::Zone, f.han_logistics, ZoneDevices::Unplace).await.unwrap();
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM structure_device_zones").fetch_one(&pool).await.unwrap();
    assert_eq!(left, 0, "deleting a room frees its devices");
    assert!(matches!(store::delete(&pool, Node::Zone, f.han_logistics, ZoneDevices::Unplace).await, Err(WriteError::NotFound)));
    store::delete(&pool, Node::Zone, f.berlin_zone, ZoneDevices::Ask).await.unwrap();
    store::delete(&pool, Node::Site, f.ber, ZoneDevices::Ask).await.unwrap();
}

#[tokio::test]
async fn a_room_moves_to_another_site_with_its_devices() {
    let pool = pool("move").await;
    let f = fixture(&pool).await;
    let d = device(&pool, "pc1", "", "Connesso").await;
    store::assign(&pool, DeviceKind::Hardware, d, Some(f.han_logistics), "a").await.unwrap();
    move_node(&pool, Node::Zone, f.han_logistics, Move { parent: Some(f.ber), position: None }, "a", false).await.unwrap();
    let site: i64 = sqlx::query_scalar("SELECT site_id FROM structure_zones WHERE id = ?").bind(f.han_logistics).fetch_one(&pool).await.unwrap();
    assert_eq!(site, f.ber);
    let berlin = Scope::from_user("Worker", Some("Local"), Some("Berlin"), None);
    assert_eq!(hardware_ids(pool.clone(), berlin).await, [d], "the device follows its room");
    // to the top of its new site, a site has no parent, an unknown site
    move_node(&pool, Node::Zone, f.han_logistics, Move { parent: None, position: Some(0) }, "a", false).await.unwrap();
    let first: i64 = sqlx::query_scalar(&format!("SELECT id FROM structure_zones WHERE site_id = ? ORDER BY {} LIMIT 1", store::ROOM_ORDER)).bind(f.ber).fetch_one(&pool).await.unwrap();
    assert_eq!(first, f.han_logistics);
    assert!(matches!(move_node(&pool, Node::Site, f.han, Move { parent: Some(f.ber), position: None }, "a", false).await, Err(WriteError::BadMove)));
    assert!(matches!(move_node(&pool, Node::Zone, f.han_office, Move { parent: Some(999), position: None }, "a", false).await, Err(WriteError::NotFound)));
    // the same label and name in the target site: refused
    room(&pool, f.han, "Desk", "", "").await;
    assert!(matches!(move_node(&pool, Node::Zone, f.berlin_zone, Move { parent: Some(f.han), position: None }, "a", false).await, Err(WriteError::Duplicate)));
}

#[tokio::test]
async fn assignment_moves_and_clears() {
    let pool = pool("assign").await;
    let f = fixture(&pool).await;
    let d = device(&pool, "pc1", "Logistica", "Connesso").await;
    assert!(matches!(store::assign(&pool, DeviceKind::Hardware, 999, Some(f.han_logistics), "a").await, Err(WriteError::NotFound)));
    assert!(matches!(store::assign(&pool, DeviceKind::Hardware, d, Some(999), "a").await, Err(WriteError::NotFound)));
    // OT inventory not created yet: nothing to place
    assert!(matches!(store::assign(&pool, DeviceKind::Ot, 1, Some(f.han_logistics), "a").await, Err(WriteError::NotFound)));
    store::assign(&pool, DeviceKind::Hardware, d, Some(f.han_logistics), "a").await.unwrap();
    store::assign(&pool, DeviceKind::Hardware, d, Some(f.berlin_zone), "a").await.unwrap();
    let zone: i64 = sqlx::query_scalar("SELECT zone_id FROM structure_device_zones WHERE device_id = ?").bind(d).fetch_one(&pool).await.unwrap();
    assert_eq!(zone, f.berlin_zone, "one zone per device");
    store::assign(&pool, DeviceKind::Hardware, d, None, "a").await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM structure_device_zones").fetch_one(&pool).await.unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn bulk_placement_is_all_or_nothing() {
    let pool = pool("bulk").await;
    let f = fixture(&pool).await;
    let a = device(&pool, "a", "", "Connesso").await;
    let b = device(&pool, "b", "", "Connesso").await;
    let bad = store::assign_many(&pool, &[(DeviceKind::Hardware, a, Some(f.han_office)), (DeviceKind::Hardware, b, Some(999))], "m").await;
    assert!(matches!(bad, Err(WriteError::NotFound)));
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM structure_device_zones").fetch_one(&pool).await.unwrap();
    assert_eq!(n, 0, "nothing placed when one item fails");
    store::assign_many(&pool, &[(DeviceKind::Hardware, a, Some(f.han_office)), (DeviceKind::Hardware, b, Some(f.berlin_zone))], "m").await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM structure_device_zones WHERE assigned_by = 'm'").fetch_one(&pool).await.unwrap();
    assert_eq!(n, 2);
}

#[tokio::test]
async fn tree_counts_status_and_scope() {
    let pool = pool("tree").await;
    let f = fixture(&pool).await;
    let on = device(&pool, "on", "Logistica", "Connesso").await;
    let off = device(&pool, "off", "Logistica", "Disconnesso").await;
    let office = device(&pool, "office", "Amministrazione", "Connesso").await;
    let berlin = device(&pool, "berlin", "Logistica", "Disconnesso").await;
    device(&pool, "loose", "Logistica", "Connesso").await;
    for (d, z) in [(on, f.han_logistics), (off, f.han_logistics), (office, f.han_office), (berlin, f.berlin_zone)] {
        store::assign(&pool, DeviceKind::Hardware, d, Some(z), "a").await.unwrap();
    }
    sqlx::query("INSERT INTO warehouses (name, city) VALUES ('Zentrale', 'Hannover'), ('Lager Nord', 'Hamburg')").execute(&pool).await.unwrap();

    let all = tree(&pool, &Scope::admin()).await.unwrap();
    assert_eq!(all.sites.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["Berlin", "Hannover"]);
    assert_eq!((all.counts.total, all.counts.online, all.counts.offline), (4, 2, 2));
    assert_eq!(all.status, Status::Warning);
    assert_eq!(all.unassigned.map(|u| u.total), Some(1));
    assert_eq!(all.sites[0].status, Status::Critical);
    let han = &all.sites[1];
    assert_eq!(han.counts.total, 3);
    assert_eq!(
        han.zones.iter().map(|z| (z.name.as_str(), z.label.as_str(), z.counts.total, z.status)).collect::<Vec<_>>(),
        [("Dock", "Hall 1 · Ground", 2, Status::Warning), ("Office", "Hall 1 · Ground", 1, Status::Ok)]
    );
    // the Sede in Hamburg has no place yet (Hannover maps by city); no site is created for it
    assert_eq!(all.sedi_without_place.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["Lager Nord"]);
    assert_eq!(all.pending_departments, None);
    let json = serde_json::to_value(&all).unwrap();
    assert!(json["sites"][0].get("buildings").is_none() && json["sites"][0]["zones"].is_array(), "{json}");

    // a Local user of Hannover, department Logistica: one site, its own room, no unassigned devices
    let local = Scope::from_user("Worker", Some("Local"), Some("han"), Some("Logistica"));
    let mine = tree(&pool, &local).await.unwrap();
    assert_eq!(mine.sites.len(), 1);
    assert_eq!(mine.sites[0].id, f.han);
    assert_eq!(mine.sites[0].zones.iter().map(|z| z.id).collect::<Vec<_>>(), [f.han_logistics]);
    assert_eq!(mine.counts.total, 2);
    assert_eq!(mine.unassigned, None);
    assert!(mine.sedi_without_place.is_empty() && mine.report.is_none());
    let json = serde_json::to_string(&mine).unwrap();
    assert!(!json.contains("Berlin") && !json.contains("Amministrazione") && !json.contains("Lager"), "{json}");
    // a Global Manager sees every site but not the Sedi list (Administrators create places)
    let manager = tree(&pool, &Scope::from_user("Manager", Some("Global"), None, None)).await.unwrap();
    assert_eq!(manager.sites.len(), 2);
    assert!(manager.sedi_without_place.is_empty());

    // the room device list follows the same rules
    assert_eq!(zone_devices(&pool, &local, f.han_logistics).await.unwrap().map(|d| d.len()), Some(2));
    assert_eq!(zone_devices(&pool, &local, f.han_office).await.unwrap(), None);
    assert_eq!(zone_devices(&pool, &local, f.berlin_zone).await.unwrap(), None);
    assert_eq!(zone_devices(&pool, &Scope::admin(), f.berlin_zone).await.unwrap().map(|d| d.len()), Some(1));

    // a Local user of an unmapped location sees nothing
    let lost = tree(&pool, &Scope::from_user("Worker", Some("Local"), Some("Paris"), None)).await.unwrap();
    assert!(lost.sites.is_empty());
    assert_eq!(lost.status, Status::Empty);
}

#[tokio::test]
async fn site_devices_are_cut_to_the_scope() {
    let pool = pool("site-devices").await;
    let f = fixture(&pool).await;
    let dock = device(&pool, "dock", "Logistica", "Connesso").await;
    let office = device(&pool, "office", "Amministrazione", "Connesso").await;
    let blank = device(&pool, "blank", "", "Connesso").await;
    for (d, z) in [(dock, f.han_logistics), (office, f.han_office), (blank, f.han_logistics)] {
        store::assign(&pool, DeviceKind::Hardware, d, Some(z), "a").await.unwrap();
    }
    let (zones, cut) = site_devices(&pool, &Scope::admin(), f.han).await.unwrap().unwrap();
    assert!(!cut);
    assert_eq!(zones.keys().copied().collect::<Vec<_>>(), [f.han_logistics, f.han_office]);
    assert_eq!(zones[&f.han_logistics].iter().map(|d| d.id).collect::<Vec<_>>(), [blank, dock]);

    let local = Scope::from_user("Worker", Some("Local"), Some("HAN"), Some("logistica"));
    let (zones, _) = site_devices(&pool, &local, f.han).await.unwrap().unwrap();
    assert_eq!(zones.keys().copied().collect::<Vec<_>>(), [f.han_logistics], "the other department's room is not listed");
    assert_eq!(zones[&f.han_logistics].len(), 2);
    assert!(site_devices(&pool, &local, f.ber).await.unwrap().is_none(), "another site is not found");
    assert!(site_devices(&pool, &Scope::admin(), 999).await.unwrap().is_none());
}

#[tokio::test]
async fn site_devices_say_when_they_are_cut() {
    let pool = pool("site-cap").await;
    let f = fixture(&pool).await;
    let limit = super::tree::SITE_DEVICES_LIMIT;
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?) \
         INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address) SELECT 'pc' || i, 'PC', '', 'M' || i, '10.0.0.1' FROM n",
    )
    .bind(limit + 5)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO structure_device_zones (kind, device_id, zone_id, assigned_at) SELECT 'hardware', ID, ?, 0 FROM Asset_Hardware").bind(f.han_office).execute(&pool).await.unwrap();
    let (zones, cut) = site_devices(&pool, &Scope::admin(), f.han).await.unwrap().unwrap();
    assert!(cut);
    assert_eq!(zones.values().map(Vec::len).sum::<usize>() as i64, limit);
}

#[tokio::test]
async fn unplaced_devices_carry_a_room_suggestion() {
    let pool = pool("suggest").await;
    let f = fixture(&pool).await;
    // "Logistica" is the department of one room only; "IT" of two; "" of none
    room(&pool, f.han, "Server", "", "IT").await;
    room(&pool, f.ber, "Server", "", "it").await;
    let log = device(&pool, "log", " logistica ", "Connesso").await;
    let it = device(&pool, "it", "IT", "Connesso").await;
    let none = device(&pool, "none", "", "Connesso").await;
    let (devices, total) = unplaced_devices(&pool, &Scope::admin(), "").await.unwrap();
    assert_eq!(total, 3);
    let suggestion = |id: i64| devices.iter().find(|d| d.device.id == id).unwrap().suggested_zone_id;
    assert_eq!(suggestion(log), Some(f.han_logistics));
    assert_eq!(suggestion(it), None, "two rooms carry IT");
    assert_eq!(suggestion(none), None);
    let json = serde_json::to_value(&devices).unwrap();
    assert!(json[0].get("suggested_zone_id").is_some() && json[0].get("kind").is_some(), "{json}");
}

#[tokio::test]
async fn device_filter_limits_sql_to_the_scope() {
    let pool = pool("filter").await;
    let f = fixture(&pool).await;
    let mine = device(&pool, "mine", "Logistica", "Connesso").await;
    let other_dept = device(&pool, "office", "Amministrazione", "Connesso").await;
    let other_site = device(&pool, "berlin", "Logistica", "Connesso").await;
    // not placed, department Logistica: only Hannover has a Logistica room, so it is Hannover's
    let loose = device(&pool, "loose", "Logistica", "Connesso").await;
    // not placed, a department no room has: no site can be told
    device(&pool, "nowhere", "Magazzino", "Connesso").await;
    store::assign(&pool, DeviceKind::Hardware, mine, Some(f.han_logistics), "a").await.unwrap();
    store::assign(&pool, DeviceKind::Hardware, other_dept, Some(f.han_office), "a").await.unwrap();
    store::assign(&pool, DeviceKind::Hardware, other_site, Some(f.berlin_zone), "a").await.unwrap();

    assert!(device_filter(&Scope::admin(), DeviceKind::Hardware, "a.ID").is_none());
    let ids = |scope: Scope| hardware_ids(pool.clone(), scope);
    assert_eq!(ids(Scope::from_user("Worker", Some("Local"), Some("HAN"), Some("logistica"))).await, [mine, loose]);
    assert_eq!(ids(Scope::from_user("Worker", Some("Local"), Some("Hannover"), None)).await, [mine, other_dept, loose]);
    assert_eq!(ids(Scope::from_user("Worker", Some("Local"), Some("Berlin"), Some("Logistica"))).await, [other_site]);
    assert!(ids(Scope::from_user("Worker", Some("Local"), None, None)).await.is_empty());
}

/// The inventory ids `device_filter` lets through for `scope`.
pub(super) async fn hardware_ids(pool: SqlitePool, scope: Scope) -> Vec<i64> {
    let (cond, binds) = device_filter(&scope, DeviceKind::Hardware, "a.ID").unwrap();
    let sql = format!("SELECT a.ID FROM Asset_Hardware a WHERE {cond} ORDER BY a.ID");
    let mut q = sqlx::query_scalar::<_, i64>(&sql);
    for b in binds {
        q = q.bind(b);
    }
    q.fetch_all(&pool).await.unwrap()
}

#[tokio::test]
async fn devices_not_yet_in_a_zone_stay_visible_to_their_site() {
    let pool = pool("unplaced").await;
    let local = |location: &str, department: Option<&str>| Scope::from_user("Worker", Some("Local"), Some(location), department);

    // no site at all: a Local user's location cannot be found, nothing is shown
    let first = device(&pool, "first", "Logistica", "Connesso").await;
    assert!(hardware_ids(pool.clone(), local("Hannover", None)).await.is_empty());

    // one site only: every device placed nowhere is of that site
    let han = site(&pool, "Hannover", "HAN").await;
    assert_eq!(hardware_ids(pool.clone(), local("HAN", None)).await, [first]);
    assert_eq!(hardware_ids(pool.clone(), local("hannover", Some("Logistica"))).await, [first]);
    assert!(hardware_ids(pool.clone(), local("Berlin", None)).await.is_empty(), "another location sees nothing");

    // a second site: a device placed nowhere belongs to the site whose rooms carry its department
    let ber = site(&pool, "Berlin", "").await;
    assert!(hardware_ids(pool.clone(), local("HAN", None)).await.is_empty(), "two sites and no room: no site can be told");
    room(&pool, han, "Dock", "", " logistica ").await;
    let berlin_office = room(&pool, ber, "Office", "", "Amministrazione").await;
    let office = device(&pool, "office", "Amministrazione", "Connesso").await;
    let blank = device(&pool, "blank", "", "Connesso").await;
    assert_eq!(hardware_ids(pool.clone(), local("HAN", None)).await, [first]);
    assert_eq!(hardware_ids(pool.clone(), local("Berlin", None)).await, [office]);
    assert!(!hardware_ids(pool.clone(), local("Berlin", None)).await.contains(&blank), "no department: no site");

    // once placed, the room decides
    store::assign(&pool, DeviceKind::Hardware, first, Some(berlin_office), "a").await.unwrap();
    assert!(hardware_ids(pool.clone(), local("HAN", None)).await.is_empty());
    assert_eq!(hardware_ids(pool.clone(), local("Berlin", None)).await, [first, office]);

    // a department carried by rooms of both sites belongs to neither
    room(&pool, ber, "Dock B", "", "Logistica").await;
    let shared = device(&pool, "shared", "Logistica", "Connesso").await;
    assert!(!hardware_ids(pool.clone(), local("HAN", None)).await.contains(&shared));
    assert!(!hardware_ids(pool.clone(), local("Berlin", None)).await.contains(&shared));
}

#[tokio::test]
async fn legacy_locations_are_listed_with_their_site() {
    let pool = pool("legacy").await;
    sqlx::raw_sql(
        "INSERT INTO users (username, password, assigned_location) VALUES ('a', 'x', 'Hannover'), ('b', 'x', ' hannover '), ('c', 'x', 'Paris'), ('d', 'x', NULL);
         INSERT INTO warehouses (name, city) VALUES ('Hannover Zentrallager', 'Hannover');",
    )
    .execute(&pool)
    .await
    .unwrap();
    let han = site(&pool, "HQ", "hannover").await;
    let rows = store::legacy_locations(&pool).await.unwrap();
    let names: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(names.len(), 3, "{rows:?}");
    assert!(rows.iter().any(|r| r.0.eq_ignore_ascii_case("hannover") && r.1 == Some(han)));
    assert!(rows.iter().any(|r| r.0 == "Paris" && r.1.is_none()));
    assert!(rows.iter().any(|r| r.0 == "Hannover Zentrallager" && r.1.is_none()));
}

#[tokio::test]
async fn of_user_reads_the_stored_fields() {
    let pool = pool("of-user").await;
    sqlx::query("INSERT INTO users (username, password, role, scope, assigned_location, assigned_department) VALUES ('w', 'x', 'Worker', 'Local', 'Berlin', 'IT')")
        .execute(&pool)
        .await
        .unwrap();
    let s = Scope::of_user(&pool, "w", "Worker").await.unwrap();
    assert_eq!((s.scope, s.location.as_str(), s.department.as_str()), (ScopeKind::Local, "Berlin", "IT"));
    let ghost = Scope::of_user(&pool, "ghost", "Worker").await.unwrap();
    assert!(!ghost.sees_site("Berlin", "Berlin"));
    assert!(Scope::of_user(&pool, "ghost", "Administrator").await.unwrap().sees_everything());
}
