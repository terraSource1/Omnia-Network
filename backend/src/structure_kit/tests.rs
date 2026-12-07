// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Kit files, validation, preview, apply (never overwrites, all or nothing), caps.

use super::plan::{apply, preview, KitError, Target};
use super::routes::parse_request;
use super::*;
use crate::structure::store::{self, Draft, Node};
use serde_json::json;
use sqlx::SqlitePool;
use std::path::PathBuf;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

async fn pool(name: &str) -> SqlitePool {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("omnia-structkit-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pool = crate::db::open(&dir.join("test.db")).await.unwrap();
    store::ensure_tables(&pool).await.unwrap();
    pool
}

async fn count(pool: &SqlitePool, table: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}")).fetch_one(pool).await.unwrap()
}

fn new_site(name: &str, legacy: &str) -> Target {
    Target::NewSite(Draft::site(name, legacy))
}

fn kit(id: &str) -> Kit {
    find(&root(), id).unwrap_or_else(|| panic!("kit {id} missing"))
}

fn sample() -> Kit {
    serde_json::from_value(json!({
        "id": "sample",
        "title": {"it": "a", "de": "a", "en": "a", "fr": "a", "es": "a"},
        "buildings": [{"name": {"it": "b", "de": "b", "en": "b", "fr": "b", "es": "b"}, "floors": [
            {"name": {"it": "f", "de": "f", "en": "f", "fr": "f", "es": "f"}, "level": 0,
             "zones": [{"name": {"it": "z", "de": "z", "en": "z", "fr": "z", "es": "z"}}]}]}]
    }))
    .unwrap()
}

#[test]
fn every_shipped_kit_loads_and_is_valid() {
    let kits = builtin(&root());
    let ids: Vec<&str> = kits.iter().map(|k| k.id.as_str()).collect();
    assert_eq!(ids, ["office", "production_hall", "retail", "school_clinic", "warehouse"]);
    for k in &kits {
        validate(k).unwrap();
        let (b, f, z) = k.sizes();
        assert!(b >= 1 && f >= 1 && z >= 1, "{} is empty", k.id);
    }
}

#[test]
fn validation_refuses_bad_kits() {
    assert!(validate(&sample()).is_ok());
    let mut k = sample();
    k.title.remove("fr");
    assert!(validate(&k).is_err(), "missing language");
    let mut k = sample();
    k.buildings[0].name.insert("de".into(), "x".repeat(81));
    assert!(validate(&k).is_err(), "name too long");
    let mut k = sample();
    k.buildings[0].name.insert("it".into(), "a\u{7}b".into());
    assert!(validate(&k).is_err(), "control character");
    let mut k = sample();
    k.buildings[0].floors[0].level = 999;
    assert!(validate(&k).is_err(), "level out of range");
    let mut k = sample();
    let z = k.buildings[0].floors[0].zones[0].clone();
    let mut twin = z.clone();
    twin.name.insert("en".into(), "Z".into());
    k.buildings[0].floors[0].zones = vec![z, twin];
    assert!(validate(&k).is_err(), "siblings alike");
    let mut k = sample();
    k.id = "../etc".into();
    assert!(validate(&k).is_err(), "bad id");
    let unknown = serde_json::from_value::<Kit>(json!({"id": "x", "title": {}, "buildings": [], "extra": 1}));
    assert!(unknown.is_err(), "unknown field");
}

#[test]
fn find_never_uses_the_id_as_a_path() {
    assert!(find(&root(), "../structure_kits/office").is_none());
    assert!(find(&root(), "OFFICE").is_none());
    assert!(find(&root(), "office").is_some());
}

#[test]
fn request_parsing() {
    let (lang, t) = parse_request(br#"{"lang":"de","site_id":4}"#).unwrap();
    assert_eq!(lang, "de");
    assert!(matches!(t, Target::Site(4)));
    let (lang, t) = parse_request(br#"{"lang":"xx","site":{"name":" Milano ","legacy_location":"MI"}}"#).unwrap();
    assert_eq!(lang, "en");
    assert!(matches!(t, Target::NewSite(d) if d.name == "Milano" && d.legacy_location == "MI"));
    assert_eq!(parse_request(br#"{"site_id":0}"#).unwrap_err(), "bad_site");
    assert_eq!(parse_request(br#"{"site_id":1,"site":{"name":"a"}}"#).unwrap_err(), "bad_site");
    assert_eq!(parse_request(br#"{"site":{"name":""}}"#).unwrap_err(), "name_required");
    assert_eq!(parse_request(b"[]").unwrap_err(), "bad_json");
}

#[tokio::test]
async fn preview_writes_nothing_and_apply_creates_everything_once() {
    let pool = pool("apply").await;
    let office = kit("office");
    let p = preview(&pool, &office, &new_site("Milano", "MI"), "it", false).await.unwrap();
    assert!(p.fits && !p.site.exists);
    assert_eq!((p.create.sites, p.create.buildings, p.create.floors, p.create.zones), (1, 0, 0, 6), "buildings and floors are labels now");
    assert_eq!(p.buildings[0].name, "Edificio principale");
    let first = &p.buildings[0].floors[0];
    assert_eq!(first.zones[0].label, format!("Edificio principale · {}", first.name));
    assert!(p.buildings[0].id.is_none() && !p.buildings[0].exists);
    assert_eq!(count(&pool, "structure_sites").await, 0);

    let done = apply(&pool, &office, &new_site("Milano", "MI"), "it", "admin", false).await.unwrap();
    let site = done.site.id.unwrap();
    assert_eq!(count(&pool, "structure_zones").await, 6);
    assert!(done.buildings.iter().all(|b| b.floors.iter().all(|f| f.zones.iter().all(|z| z.id.is_some()))));
    assert_eq!(count(&pool, "structure_buildings").await + count(&pool, "structure_floors").await, 0, "no level is written");
    let labels: Vec<(String, i64)> = sqlx::query_as("SELECT label, sort_order FROM structure_zones ORDER BY sort_order").fetch_all(&pool).await.unwrap();
    assert_eq!(labels.iter().map(|l| l.1).collect::<Vec<_>>(), [1, 2, 3, 4, 5, 6], "rooms numbered in the kit's order");
    assert!(labels.iter().all(|l| l.0.starts_with("Edificio principale · ")));

    // again on the same site: everything exists, nothing is created
    let again = apply(&pool, &office, &Target::Site(site), "it", "admin", false).await.unwrap();
    assert_eq!(again.create, Default::default());
    assert_eq!(again.keep.zones, 6);
    assert!(again.buildings.iter().all(|b| b.exists));
    assert_eq!(count(&pool, "structure_zones").await, 6);

    // a new site with a name or legacy location in use is refused
    assert!(matches!(apply(&pool, &office, &new_site("milano", ""), "it", "a", false).await, Err(KitError::Duplicate)));
    assert!(matches!(preview(&pool, &office, &new_site("Roma", "mi"), "it", false).await, Err(KitError::Duplicate)));
    assert!(matches!(preview(&pool, &office, &Target::Site(999), "it", false).await, Err(KitError::SiteNotFound)));
}

#[tokio::test]
async fn existing_rooms_are_kept_and_only_missing_ones_added() {
    let pool = pool("merge").await;
    let site = store::create(&pool, Node::Site, None, &Draft::site("Shop", ""), "t", false).await.unwrap();
    // the same label and name in another case: kept with its department; the Admin's own room too
    let zone = store::create(&pool, Node::Zone, Some(site), &Draft::room("CHECKOUTS", "store · ground FLOOR", "Retail"), "t", false).await.unwrap();
    let mine = store::create(&pool, Node::Zone, Some(site), &Draft::room("My own room", "", ""), "t", false).await.unwrap();
    // a room of the same name under another label is a different room
    store::create(&pool, Node::Zone, Some(site), &Draft::room("Stockroom", "Annex", ""), "t", false).await.unwrap();

    let p = apply(&pool, &kit("retail"), &Target::Site(site), "en", "admin", false).await.unwrap();
    assert_eq!(p.keep.zones, 1);
    assert_eq!(p.create.zones, 3);
    let checkouts = p.buildings[0].floors[0].zones.iter().find(|z| z.name == "Checkouts").unwrap();
    assert_eq!((checkouts.id, checkouts.exists), (Some(zone), true));
    let (name, dept): (String, String) = sqlx::query_as("SELECT name, department FROM structure_zones WHERE id = ?").bind(zone).fetch_one(&pool).await.unwrap();
    assert_eq!((name.as_str(), dept.as_str()), ("CHECKOUTS", "Retail"));
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM structure_zones WHERE id = ?").bind(mine).fetch_one(&pool).await.unwrap();
    assert_eq!(n, 1);
    assert_eq!(count(&pool, "structure_zones").await, 6);
    // the new rooms of the label follow the existing one
    let order: Vec<String> = sqlx::query_scalar(&format!("SELECT name FROM structure_zones WHERE site_id = ? ORDER BY {}", store::ROOM_ORDER)).bind(site).fetch_all(&pool).await.unwrap();
    let at = order.iter().position(|n| n == "CHECKOUTS").unwrap();
    assert_eq!(&order[at + 1..at + 4], ["Sales floor", "Stockroom", "Back office"]);
}

#[tokio::test]
async fn a_cap_refuses_the_whole_kit() {
    let pool = pool("caps").await;
    let site = store::create(&pool, Node::Site, None, &Draft::site("Shop", ""), "t", true).await.unwrap();
    let per_site = store::caps(Node::Zone, true).per_parent;
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?) \
         INSERT INTO structure_zones (site_id, name, created_at, updated_at) SELECT ?, 'z' || i, 0, 0 FROM n",
    )
    .bind(per_site - 2)
    .bind(site)
    .execute(&pool)
    .await
    .unwrap();
    let before = count(&pool, "structure_zones").await;
    let p = preview(&pool, &kit("retail"), &Target::Site(site), "en", true).await.unwrap();
    assert!(!p.fits);
    assert_eq!(p.full, Some("zone"));
    assert!(matches!(apply(&pool, &kit("retail"), &Target::Site(site), "en", "a", true).await, Err(KitError::Full("zone"))));
    assert_eq!(count(&pool, "structure_zones").await, before);
    // without Lite the same kit fits
    assert!(preview(&pool, &kit("retail"), &Target::Site(site), "en", false).await.unwrap().fits);
}
