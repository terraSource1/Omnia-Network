// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20a-man part B: maintenance plans and due dates. A category plan reaches every device
//! of the category (and a device added later), `close_due` rolls the interval, the states at their
//! boundaries, validation and levels, the scope of the due list, and the daily summary sent once
//! per item and state with no flood when the channels first become ready.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::{NaiveDate, NaiveDateTime};
use common::{TestApp, LAN_CLIENT};
use omnia_backend_rust::alert_channels::ChannelMessage;
use omnia_backend_rust::iot::advice_job::AdviceDeliver;
use omnia_backend_rust::maintenance::plans::{self, job, store};
use omnia_backend_rust::scope::Scope;
use serde_json::{json, Value};
use std::sync::Mutex;
use tower::ServiceExt;

fn date(s: &str) -> NaiveDate {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
}

fn at(day: &str, hour: u32) -> NaiveDateTime {
    date(day).and_hms_opt(hour, 0, 0).unwrap()
}

async fn device(app: &TestApp, id: i64, name: &str, kind: &str, mac: &str) {
    sqlx::query("INSERT INTO Asset_Hardware (ID, Nome, Reparto, Tipo_Dispositivo, IP_Address, MAC_Address) VALUES (?, ?, '', ?, ?, ?)")
        .bind(id)
        .bind(name)
        .bind(kind)
        .bind(format!("10.0.0.{id}"))
        .bind(mac)
        .execute(&app.pool)
        .await
        .unwrap();
}

async fn call(app: &TestApp, user: &str, role: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, user, role).await;
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn admin(app: &TestApp, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    call(app, "boss", "Administrator", method, uri, body).await
}

/// The open items: (plan, key, due date).
async fn open_items(app: &TestApp) -> Vec<(i64, String, String)> {
    sqlx::query_as("SELECT plan_id, asset_key, due_date FROM maintenance_due WHERE state = 'open' ORDER BY plan_id, asset_key").fetch_all(&app.pool).await.unwrap()
}

async fn new_plan(app: &TestApp, body: Value) -> store::Plan {
    let draft = store::parse_draft(&body, None).unwrap();
    let id = store::insert_plan(&app.pool, &draft, "test").await.unwrap();
    store::load_plan(&app.pool, id).await.unwrap().unwrap()
}

#[tokio::test]
async fn a_category_plan_reaches_every_device_and_later_ones_and_close_due_rolls_the_interval() {
    let app = TestApp::new("maint-plans-category").await;
    device(&app, 1, "printer-a", "Drucker", "AA:00:00:00:00:01").await;
    device(&app, 2, "printer-b", "Zebra label printer", "AA:00:00:00:00:02").await;
    device(&app, 3, "office-pc", "PC", "AA:00:00:00:00:03").await;

    let (status, body) = admin(&app, "POST", "/api/maintenance/plans", Some(json!({ "scope_kind": "category", "scope_value": "printer", "kind": "cleaning", "interval_days": 90 }))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["created_due"], 2);
    let plan_id = body["plan"]["id"].as_i64().unwrap();
    assert_eq!((body["plan"]["notice_days"].as_i64(), body["plan"]["active"].as_bool(), body["plan"]["created_by"].as_str()), (Some(14), Some(true), Some("boss")));
    let items = open_items(&app).await;
    assert_eq!(items.iter().map(|i| i.1.as_str()).collect::<Vec<_>>(), ["it:AA:00:00:00:00:01", "it:AA:00:00:00:00:02"]);

    // the same plan twice is refused
    let (status, body) = admin(&app, "POST", "/api/maintenance/plans", Some(json!({ "scope_kind": "category", "scope_value": "printer", "kind": "cleaning", "interval_days": 30 }))).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::CONFLICT, Some("plan_exists")));

    // a printer added later gets its item from the daily job; one removed loses its open item
    device(&app, 4, "printer-c", "Stampante", "AA:00:00:00:00:04").await;
    sqlx::query("DELETE FROM Asset_Hardware WHERE ID = 2").execute(&app.pool).await.unwrap();
    assert_eq!(store::sync_all(&app.ctx, date("2026-11-12")).await.unwrap(), (1, 1));
    let items = open_items(&app).await;
    assert_eq!(items.iter().map(|i| i.1.as_str()).collect::<Vec<_>>(), ["it:AA:00:00:00:00:01", "it:AA:00:00:00:00:04"]);
    assert_eq!(items[1].2, "2027-02-10", "first due: the day it was added + 90 days");
    assert_eq!(store::sync_all(&app.ctx, date("2026-11-13")).await.unwrap(), (0, 0), "nothing twice");

    // a check closes the item: the next one is due done_on + 90 days
    let due_id: i64 = sqlx::query_scalar("SELECT id FROM maintenance_due WHERE asset_key = 'it:AA:00:00:00:00:04' AND state = 'open'").fetch_one(&app.pool).await.unwrap();
    plans::close_due(&app.pool, due_id, "2026-12-01T10:30:00", 77).await.unwrap();
    let closed: (String, Option<String>, Option<i64>) = sqlx::query_as("SELECT state, done_on, check_id FROM maintenance_due WHERE id = ?").bind(due_id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(closed, ("done".into(), Some("2026-12-01".into()), Some(77)));
    let next: Vec<(i64, String, String)> = open_items(&app).await.into_iter().filter(|i| i.1 == "it:AA:00:00:00:00:04").collect();
    assert_eq!(next, [(plan_id, "it:AA:00:00:00:00:04".into(), "2027-03-01".into())]);
    // closing it again changes nothing; a missing item or a bad date is an error
    plans::close_due(&app.pool, due_id, "2026-12-05", 78).await.unwrap();
    assert_eq!(open_items(&app).await.len(), 2);
    assert!(matches!(plans::close_due(&app.pool, 9999, "2026-12-05", 1).await, Err(sqlx::Error::RowNotFound)));
    assert!(plans::close_due(&app.pool, due_id, "soon", 1).await.is_err());

    // a longer interval moves the open items; switching the plan off removes them, the history stays
    let (status, body) = admin(&app, "PUT", &format!("/api/maintenance/plans/{plan_id}"), Some(json!({ "interval_days": 100 }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(open_items(&app).await.iter().find(|i| i.1 == "it:AA:00:00:00:00:04").unwrap().2, "2027-03-11");
    let (_, body) = admin(&app, "PUT", &format!("/api/maintenance/plans/{plan_id}"), Some(json!({ "active": false }))).await;
    assert_eq!(body["removed_due"], 2);
    assert!(open_items(&app).await.is_empty());
    let (_, body) = admin(&app, "DELETE", &format!("/api/maintenance/plans/{plan_id}"), None).await;
    assert_eq!(body["deleted"], plan_id);
    let history: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM maintenance_due WHERE state = 'done'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(history, 1);
    assert_eq!(admin(&app, "DELETE", &format!("/api/maintenance/plans/{plan_id}"), None).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn states_at_their_boundaries() {
    let app = TestApp::new("maint-plans-states").await;
    let plan = new_plan(&app, json!({ "scope_kind": "asset", "scope_value": "snmp:1", "kind": "inspection", "interval_days": 30, "notice_days": 14 })).await;
    let today = date("2026-11-12");
    for (n, due) in [(1, "2026-11-11"), (2, "2026-11-12"), (3, "2026-11-26"), (4, "2026-11-27")] {
        sqlx::query("INSERT INTO maintenance_due (plan_id, asset_key, plan_kind, due_date, state, created_at) VALUES (?, ?, 'inspection', ?, 'open', '')")
            .bind(plan.id)
            .bind(format!("snmp:{}", 100 + n))
            .bind(due)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    let q = store::DueQuery { state: "open".into(), limit: 100, ..Default::default() };
    let (items, total, counts) = store::list_due(&app.ctx, &Scope::unrestricted(), &q, today).await.unwrap();
    let states: Vec<(&str, &str, i64)> = items.iter().map(|i| (i["due_date"].as_str().unwrap(), i["state"].as_str().unwrap(), i["days_left"].as_i64().unwrap())).collect();
    assert_eq!(states, [("2026-11-11", "overdue", -1), ("2026-11-12", "due_soon", 0), ("2026-11-26", "due_soon", 14), ("2026-11-27", "scheduled", 15)]);
    assert_eq!((total, counts), (4, json!({ "overdue": 1, "due_soon": 2, "scheduled": 1 })));
    let q = store::DueQuery { state: "due_soon".into(), limit: 100, ..Default::default() };
    assert_eq!(store::list_due(&app.ctx, &Scope::unrestricted(), &q, today).await.unwrap().1, 2);
    // a notice of 0 days: only today is due soon
    sqlx::query("UPDATE maintenance_plans SET notice_days = 0").execute(&app.pool).await.unwrap();
    let (_, _, counts) = store::list_due(&app.ctx, &Scope::unrestricted(), &q, today).await.unwrap();
    assert_eq!(counts, json!({ "overdue": 1, "due_soon": 1, "scheduled": 2 }));
}

#[tokio::test]
async fn validation_levels_and_suggestions() {
    let app = TestApp::new("maint-plans-validation").await;
    let base = json!({ "scope_kind": "category", "scope_value": "server", "kind": "inspection", "interval_days": 30 });
    let with = |k: &str, v: Value| {
        let mut b = base.clone();
        b[k] = v;
        b
    };
    for (body, code) in [
        (with("interval_days", json!(0)), "bad_interval"),
        (with("interval_days", json!(3651)), "bad_interval"),
        (with("interval_days", json!("30")), "bad_interval"),
        (with("notice_days", json!(-1)), "bad_notice"),
        (with("checklist", json!(vec!["x"; 31])), "bad_checklist"),
        (with("checklist", json!(["a".repeat(201)])), "bad_checklist"),
        (with("checklist", json!([" "])), "bad_checklist"),
        (with("scope_value", json!("ups")), "bad_category"),
        (with("kind", json!("repair")), "bad_kind"),
        (with("scope_kind", json!("site")), "bad_scope_kind"),
        (json!({ "scope_kind": "asset", "scope_value": "pc:1", "kind": "inspection", "interval_days": 30 }), "bad_asset_key"),
        (json!({ "suggested": "ups_battery" }), "bad_suggestion"),
        (json!([1]), "bad_json"),
    ] {
        let (status, answer) = admin(&app, "POST", "/api/maintenance/plans", Some(body.clone())).await;
        assert_eq!((status, answer["code"].as_str()), (StatusCode::BAD_REQUEST, Some(code)), "{body}");
    }
    let ok = with("checklist", json!(vec!["b".repeat(200); 30]));
    assert_eq!(admin(&app, "POST", "/api/maintenance/plans", Some(ok)).await.0, StatusCode::CREATED, "the limits themselves pass");

    // plans are Admin, reads included; the due list is Operator+
    assert_eq!(call(&app, "worker", "Worker", "GET", "/api/maintenance/plans", None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, "worker", "Worker", "POST", "/api/maintenance/plans", Some(base.clone())).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, "manager", "Manager", "DELETE", "/api/maintenance/plans/1", None).await.0, StatusCode::FORBIDDEN);
    let (status, body) = call(&app, "worker", "Worker", "GET", "/api/maintenance/due", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((body["total"].as_i64(), body["limit"].as_i64()), (Some(0), Some(100)));
    assert_eq!(call(&app, "viewer", "Viewer", "GET", "/api/maintenance/due", None).await.0, StatusCode::FORBIDDEN);
    for bad in ["state=late", "key=bad", "from=2026-1-1", "from=2026-11-12&to=2026-11-01", "from=2026-01-01&to=2027-06-01", "limit=501", "offset=-1", "plan_id=x"] {
        let (status, _) = call(&app, "worker", "Worker", "GET", &format!("/api/maintenance/due?{bad}"), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }

    // suggestions: none active until enabled; enabling one makes it a plan in the asked language
    let (status, body) = admin(&app, "GET", "/api/maintenance/plans/suggested?lang=it", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids: Vec<&str> = body["items"].as_array().unwrap().iter().map(|s| s["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["printer_cleaning", "server_inspection", "network_firmware", "computer_preventive"]);
    assert_eq!(body["items"][1]["exists"], true, "the server inspection plan above has the same scope and kind");
    assert_eq!(body["items"][0]["exists"], false);
    assert_eq!(body["links"][0]["category"], "medical");
    let (status, body) = admin(&app, "POST", "/api/maintenance/plans", Some(json!({ "suggested": "printer_cleaning", "lang": "de" }))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!((body["plan"]["interval_days"].as_i64(), body["plan"]["checklist"][2].as_str()), (Some(90), Some("Testseite drucken")));
    let (_, body) = admin(&app, "GET", "/api/maintenance/plans", None).await;
    assert_eq!(body["total"], 2);
    assert_eq!(body["items"][0]["counts"], json!({ "overdue": 0, "due_soon": 0, "scheduled": 0 }));
}

#[tokio::test]
async fn a_local_user_sees_the_items_of_the_devices_it_reaches() {
    let app = TestApp::new("maint-plans-scope").await;
    let pool = &app.pool;
    omnia_backend_rust::structure::store::ensure_tables(pool).await.unwrap();
    device(&app, 1, "pc-x", "PC", "AA:00:00:00:00:01").await;
    device(&app, 2, "pc-y", "PC", "AA:00:00:00:00:02").await;
    for (site, n) in [("Hannover", 1), ("Milano", 2)] {
        for sql in [
            format!("INSERT INTO structure_sites (id, name, legacy_location, created_at, updated_at) VALUES ({n}, 'Sede {n}', '{site}', 0, 0)"),
            format!("INSERT INTO structure_buildings (id, site_id, name, created_at, updated_at) VALUES ({n}, {n}, 'B', 0, 0)"),
            format!("INSERT INTO structure_floors (id, building_id, name, created_at, updated_at) VALUES ({n}, {n}, 'F', 0, 0)"),
            format!("INSERT INTO structure_zones (id, site_id, floor_id, name, created_at, updated_at) VALUES ({n}, {n}, {n}, 'Z', 0, 0)"),
            format!("INSERT INTO structure_device_zones (kind, device_id, zone_id, assigned_at) VALUES ('hardware', {n}, {n}, 0)"),
        ] {
            sqlx::query(&sql).execute(pool).await.unwrap();
        }
    }
    let (status, _) = admin(&app, "POST", "/api/maintenance/plans", Some(json!({ "scope_kind": "category", "scope_value": "computer", "kind": "preventive", "interval_days": 180 }))).await;
    assert_eq!(status, StatusCode::CREATED);
    admin(&app, "POST", "/api/maintenance/plans", Some(json!({ "scope_kind": "asset", "scope_value": "ssh:4", "kind": "inspection", "interval_days": 30 }))).await;
    sqlx::query("INSERT INTO users (username, password, role, scope, assigned_location) VALUES ('local-x', 'x', 'Worker', 'Local', 'Hannover')").execute(pool).await.unwrap();
    let (status, body) = call(&app, "local-x", "Worker", "GET", "/api/maintenance/due", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let keys: Vec<&str> = body["items"].as_array().unwrap().iter().map(|i| i["asset_key"].as_str().unwrap()).collect();
    assert_eq!(keys, ["it:AA:00:00:00:00:01"], "its site's device only; other kinds stay hidden until part A's scope rule");
    assert_eq!((body["total"].as_i64(), body["items"][0]["name"].as_str()), (Some(1), Some("pc-x")));
    let (_, body) = admin(&app, "GET", "/api/maintenance/due", None).await;
    assert_eq!(body["total"], 3);
}

struct Fake {
    email: bool,
    channels: Vec<&'static str>,
    emails: Mutex<Vec<(String, String)>>,
    messages: Mutex<Vec<(&'static str, ChannelMessage)>>,
}

impl Fake {
    fn new(email: bool, channels: Vec<&'static str>) -> Self {
        Self { email, channels, emails: Mutex::new(Vec::new()), messages: Mutex::new(Vec::new()) }
    }
}

impl AdviceDeliver for Fake {
    async fn email_ready(&self) -> bool {
        self.email
    }
    async fn ready_channels(&self) -> Vec<&'static str> {
        self.channels.clone()
    }
    async fn send_email(&self, subject: &str, html: String) -> Result<(), String> {
        self.emails.lock().unwrap().push((subject.to_string(), html));
        Ok(())
    }
    async fn send_channel(&self, channel: &'static str, message: &ChannelMessage) -> Result<(), String> {
        self.messages.lock().unwrap().push((channel, message.clone()));
        Ok(())
    }
}

#[tokio::test]
async fn the_daily_summary_goes_once_per_item_and_state_without_a_flood() {
    let app = TestApp::new("maint-plans-summary").await;
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('digest_language', 'en')").execute(&app.pool).await.unwrap();
    device(&app, 1, "<b>printer</b>", "Printer", "AA:00:00:00:00:01").await;
    device(&app, 2, "printer-2", "Printer", "AA:00:00:00:00:02").await;
    let nothing = Fake::new(false, vec![]);
    assert_eq!(job::tick(&app.ctx, &nothing, at("2026-11-12", 9)).await.unwrap(), None, "no plan: the job does nothing");
    assert!(!store::tables_exist(&app.pool).await.unwrap(), "and creates no table");

    let plan = new_plan(&app, json!({ "scope_kind": "category", "scope_value": "printer", "kind": "cleaning", "interval_days": 10, "notice_days": 3 })).await;
    store::sync_one(&app.ctx, &plan, date("2026-11-01")).await.unwrap(); // both due on 2026-11-11

    // nothing ready to receive: nothing is marked
    assert_eq!(job::tick(&app.ctx, &nothing, at("2026-11-12", 9)).await.unwrap(), None);
    let marked: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM maintenance_due WHERE notified_state IS NOT NULL").fetch_one(&app.pool).await.unwrap();
    assert_eq!(marked, 0);

    // the first day a channel is ready: one summary with counts only (the backlog)
    let ready = Fake::new(true, vec!["telegram"]);
    assert_eq!(job::tick(&app.ctx, &ready, at("2026-11-13", 7)).await.unwrap(), None, "before 08:00");
    let s = job::tick(&app.ctx, &ready, at("2026-11-13", 8)).await.unwrap().unwrap();
    assert_eq!((s.overdue, s.due_soon, s.backlog), (2, 0, true));
    assert_eq!(ready.messages.lock().unwrap().len(), 1);
    assert!(!ready.emails.lock().unwrap()[0].1.contains("printer"), "the backlog names no device");
    assert_eq!(job::tick(&app.ctx, &ready, at("2026-11-13", 20)).await.unwrap(), None, "once a day");

    // next days: nothing new, nothing sent; a new item due soon is reported once, with its name escaped
    assert_eq!(job::tick(&app.ctx, &ready, at("2026-11-14", 8)).await.unwrap(), None);
    let first: i64 = sqlx::query_scalar("SELECT id FROM maintenance_due WHERE asset_key = 'it:AA:00:00:00:00:01'").fetch_one(&app.pool).await.unwrap();
    plans::close_due(&app.pool, first, "2026-11-08", 1).await.unwrap(); // next due 2026-11-18: due soon from 11-15
    let s = job::tick(&app.ctx, &ready, at("2026-11-15", 8)).await.unwrap().unwrap();
    assert_eq!((s.overdue, s.due_soon, s.backlog), (0, 1, false));
    let emails = ready.emails.lock().unwrap().clone();
    assert!(emails[1].1.contains("Cleaning · 2026-11-18 · due soon · &lt;b&gt;printer&lt;/b&gt;"), "{}", emails[1].1);
    let messages = ready.messages.lock().unwrap().clone();
    assert!(!messages[1].1.details.contains("printer") && messages[1].1.severity == "LOW", "chat channels name no device");
    assert_eq!(job::tick(&app.ctx, &ready, at("2026-11-16", 8)).await.unwrap(), None, "the same state is not reported twice");
    // the same item overdue: reported once more
    let s = job::tick(&app.ctx, &ready, at("2026-11-19", 8)).await.unwrap().unwrap();
    assert_eq!((s.overdue, s.due_soon), (1, 0));
    assert_eq!(ready.messages.lock().unwrap().last().unwrap().1.severity, "MEDIUM");
    let audit: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM system_settings WHERE key = ? AND value = '1'").bind(job::CHANNELS_READY_KEY).fetch_one(&app.pool).await.unwrap();
    assert_eq!(audit, 1);
}
