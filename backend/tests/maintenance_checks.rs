// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20a-man part C: manual maintenance checks. Levels (read and record Operational, delete
//! Admin), edits and deletions in the audit chain with old and new state, the history filters,
//! the due item a check closes, the scope of a Local user, the one-time copy of the old register
//! (German values, missing MAC, the old default department, run twice) and the person's export
//! and erasure.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{TestApp, LAN_CLIENT};
use serde_json::{json, Value};
use tower::ServiceExt;

const BASE: &str = "/api/maintenance/checks";

async fn app(name: &str) -> TestApp {
    std::env::set_var("OMNIA_TESTING", "1");
    let app = TestApp::new(name).await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    app
}

async fn call(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 22).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn token(app: &TestApp, user: &str, role: &str) -> String {
    common::session_with_user(&app.pool, user, role).await
}

async fn exec(app: &TestApp, sql: &str) {
    sqlx::query(sql).execute(&app.pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn count(app: &TestApp, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&app.pool).await.unwrap()
}

async fn audit_details(app: &TestApp, event: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT details FROM security_audit_chain WHERE event = ? ORDER BY id").bind(event).fetch_all(&app.pool).await.unwrap_or_default()
}

fn today() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

#[tokio::test]
async fn levels_edits_and_deletions_are_checked_and_audited() {
    let app = app("maint-checks-levels").await;
    let viewer = token(&app, "vera", "Viewer").await;
    let worker = token(&app, "mario", "Worker").await;
    let boss = token(&app, "boss", "Administrator").await;

    let (status, _) = call(&app, &viewer, "GET", BASE, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "reading checks needs Operational");
    let (status, _) = call(&app, &viewer, "POST", BASE, Some(json!({"asset_key": "it:AA:BB:CC:DD:EE:01", "state": "ok"}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let new = json!({"asset_key": "it:AA:BB:CC:DD:EE:01", "state": "ok", "score": 5, "category": "printer",
                     "checklist": [{"item": "Clean the print head", "done": true}], "notes": "fine"});
    let (status, created) = call(&app, &worker, "POST", BASE, Some(new)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let item = &created["item"];
    let id = item["id"].as_i64().unwrap();
    assert_eq!(item["operator"], "mario", "the operator is the logged-in user by default");
    assert_eq!(item["created_by"], "mario");
    assert_eq!(item["checked_on"], today());
    assert_eq!(item["checklist"], json!([{"item": "Clean the print head", "done": true}]));
    assert_eq!(item["migrated"], false);
    assert_eq!(created["due_closed"], false);

    // anonymous: no name stored, but who recorded it is still known
    let (status, anon) = call(&app, &worker, "POST", BASE, Some(json!({"asset_key": "snmp:3", "state": "ok", "operator": ""}))).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(anon["item"]["operator"], Value::Null);
    assert_eq!(anon["item"]["created_by"], "mario");

    // refusals carry a fixed code
    for (body, code) in [
        (json!({"asset_key": "it:AA", "state": "Voll einsatzbereit"}), "bad_state"),
        (json!({"state": "ok"}), "bad_key"),
        (json!({"asset_key": "it:AA", "state": "ok", "score": 9}), "bad_score"),
        (json!({"asset_key": "it:AA", "state": "ok", "Reparto": "x"}), "unknown_field"),
    ] {
        let (status, answer) = call(&app, &worker, "POST", BASE, Some(body)).await;
        assert_eq!((status, answer["code"].as_str()), (StatusCode::BAD_REQUEST, Some(code)));
    }

    // an Operational user edits; old and new state go to the audit chain, not the notes
    let (status, edited) = call(&app, &worker, "PUT", &format!("{BASE}/{id}"), Some(json!({"state": "out_of_service", "notes": "secret remark"}))).await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    assert_eq!(edited["item"]["state"], "out_of_service");
    assert_eq!(edited["item"]["score"], 5, "fields not sent stay");
    assert_eq!(edited["item"]["updated_by"], "mario");
    let lines = audit_details(&app, "maintenance_check_updated").await;
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("state ok -> out_of_service") && lines[0].contains("notes"), "{}", lines[0]);
    assert!(!lines[0].contains("secret remark"));
    let (status, answer) = call(&app, &worker, "PUT", &format!("{BASE}/{id}"), Some(json!({"asset_key": "it:FF"}))).await;
    assert_eq!((status, answer["code"].as_str()), (StatusCode::BAD_REQUEST, Some("immutable_field")));
    let (status, _) = call(&app, &worker, "PUT", &format!("{BASE}/9999"), Some(json!({"state": "ok"}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // deleting is Admin
    let (status, _) = call(&app, &worker, "DELETE", &format!("{BASE}/{id}"), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, answer) = call(&app, &boss, "DELETE", &format!("{BASE}/{id}"), None).await;
    assert_eq!((status, answer["deleted"].as_i64()), (StatusCode::OK, Some(id)));
    let lines = audit_details(&app, "maintenance_check_deleted").await;
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains(&format!("#{id}")) && lines[0].contains("out_of_service"), "{}", lines[0]);
    let (status, _) = call(&app, &boss, "DELETE", &format!("{BASE}/{id}"), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn history_filters_by_device_and_dates_and_pages() {
    let app = app("maint-checks-history").await;
    let worker = token(&app, "mario", "Worker").await;
    for (key, date) in [("it:AA", "2026-01-10"), ("it:AA", "2026-03-05"), ("it:AA", "2026-02-01"), ("snmp:7", "2026-02-15")] {
        let (status, _) = call(&app, &worker, "POST", BASE, Some(json!({"asset_key": key, "state": "ok", "checked_on": date}))).await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let (_, all) = call(&app, &worker, "GET", BASE, None).await;
    assert_eq!(all["total"], 4);
    assert_eq!((all["limit"].as_i64(), all["offset"].as_i64()), (Some(100), Some(0)));

    let (_, device) = call(&app, &worker, "GET", &format!("{BASE}?key=it:AA"), None).await;
    let dates: Vec<&str> = device["items"].as_array().unwrap().iter().map(|i| i["checked_on"].as_str().unwrap()).collect();
    assert_eq!(dates, ["2026-03-05", "2026-02-01", "2026-01-10"], "newest first");

    let (_, february) = call(&app, &worker, "GET", &format!("{BASE}?from=2026-02-01&to=2026-02-28"), None).await;
    assert_eq!(february["total"], 2);

    let (_, page) = call(&app, &worker, "GET", &format!("{BASE}?key=it:AA&limit=1&offset=1"), None).await;
    assert_eq!((page["total"].as_i64(), page["items"].as_array().unwrap().len()), (Some(3), 1));
    assert_eq!(page["items"][0]["checked_on"], "2026-02-01");

    for (query, code) in [("from=2026-02-30", "bad_date"), ("from=2026-03-01&to=2026-02-01", "bad_range"), ("key=nokind", "bad_key")] {
        let (status, answer) = call(&app, &worker, "GET", &format!("{BASE}?{query}"), None).await;
        assert_eq!((status, answer["code"].as_str()), (StatusCode::BAD_REQUEST, Some(code)), "{query}");
    }
    let (status, _) = call(&app, &worker, "GET", &format!("{BASE}?limit=501"), None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn a_check_with_due_id_must_match_its_due_item() {
    let app = app("maint-checks-due").await;
    let worker = token(&app, "mario", "Worker").await;
    let body = |key: &str, due: i64| json!({"asset_key": key, "state": "ok", "due_id": due});

    // no due item exists at all
    let (status, answer) = call(&app, &worker, "POST", BASE, Some(body("it:AA", 1))).await;
    assert_eq!((status, answer["code"].as_str()), (StatusCode::NOT_FOUND, Some("due_not_found")));

    omnia_backend_rust::maintenance::plans::store::ensure_tables(&app.pool).await.unwrap();
    exec(&app, "INSERT INTO maintenance_due (id, plan_id, asset_key, plan_kind, due_date, state, created_at) VALUES (1, 1, 'it:AA', 'cleaning', '2026-01-01', 'open', '2026-01-01')").await;
    let (status, answer) = call(&app, &worker, "POST", BASE, Some(body("it:BB", 1))).await;
    assert_eq!((status, answer["code"].as_str()), (StatusCode::BAD_REQUEST, Some("due_other_asset")));
    let (status, answer) = call(&app, &worker, "POST", BASE, Some(body("it:AA", 2))).await;
    assert_eq!((status, answer["code"].as_str()), (StatusCode::NOT_FOUND, Some("due_not_found")));
    assert_eq!(count(&app, "SELECT COUNT(*) FROM maintenance_checks").await, 0, "nothing recorded on a refusal");

    let (status, created) = call(&app, &worker, "POST", BASE, Some(body("it:AA", 1))).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["due_closed"], true);
    assert_eq!(created["item"]["due_id"], 1);
    let id = created["item"]["id"].as_i64().unwrap();
    // the due item stays with its check: an edit cannot move it
    let (status, answer) = call(&app, &worker, "PUT", &format!("{BASE}/{id}"), Some(json!({"due_id": null}))).await;
    assert_eq!((status, answer["code"].as_str()), (StatusCode::BAD_REQUEST, Some("immutable_field")));
}

/// A check recorded for a due item closes it through part B's `plans::close_due`.
#[tokio::test]
async fn a_check_with_due_id_closes_the_due_item() {
    let app = app("maint-checks-close-due").await;
    let worker = token(&app, "mario", "Worker").await;
    // the plan and its due item through part B's own tables
    omnia_backend_rust::maintenance::checks::ensure_schema(&app.pool).await.unwrap();
    let boss = token(&app, "boss", "Administrator").await;
    let (status, plan) = call(
        &app,
        &boss,
        "POST",
        "/api/maintenance/plans",
        Some(json!({"scope_kind": "asset", "scope_value": "it:AA", "kind": "cleaning", "interval_days": 90, "notice_days": 14, "checklist": [], "active": true})),
    )
    .await;
    assert!(status.is_success(), "{plan}");
    let due_id: i64 = sqlx::query_scalar("SELECT id FROM maintenance_due WHERE asset_key = 'it:AA' ORDER BY id LIMIT 1").fetch_one(&app.pool).await.unwrap();
    let (status, created) = call(&app, &worker, "POST", BASE, Some(json!({"asset_key": "it:AA", "state": "ok", "due_id": due_id, "checked_on": "2026-01-15"}))).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["item"]["plan_kind"], "cleaning", "taken from the plan");
    let check_id = created["item"]["id"].as_i64().unwrap();
    let (done_on, closed_by): (Option<String>, Option<i64>) =
        sqlx::query_as("SELECT done_on, check_id FROM maintenance_due WHERE id = ?").bind(due_id).fetch_one(&app.pool).await.unwrap();
    assert_eq!((done_on.as_deref(), closed_by), (Some("2026-01-15"), Some(check_id)));
    assert!(count(&app, &format!("SELECT COUNT(*) FROM maintenance_due WHERE asset_key = 'it:AA' AND id != {due_id} AND done_on IS NULL")).await >= 1, "the next one exists");
}

#[tokio::test]
async fn a_local_user_sees_and_writes_only_devices_of_their_site() {
    let app = app("maint-checks-scope").await;
    omnia_backend_rust::structure::store::ensure_tables(&app.pool).await.unwrap();
    exec(&app, "INSERT INTO Asset_Hardware (ID, Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address) VALUES (1, 'here', 'PC', '', 'AA:AA:AA:AA:AA:01', '10.1.0.1'), (2, 'there', 'PC', '', 'BB:BB:BB:BB:BB:02', '10.2.0.2')").await;
    // device 1 in Hannover, device 2 in Milano
    for (n, site) in [(1, "Hannover"), (2, "Milano")] {
        exec(&app, &format!("INSERT INTO structure_sites (id, name, legacy_location, created_at, updated_at) VALUES ({n}, 'Sede {n}', '{site}', 0, 0)")).await;
        exec(&app, &format!("INSERT INTO structure_buildings (id, site_id, name, created_at, updated_at) VALUES ({n}, {n}, 'B', 0, 0)")).await;
        exec(&app, &format!("INSERT INTO structure_floors (id, building_id, name, created_at, updated_at) VALUES ({n}, {n}, 'F', 0, 0)")).await;
        exec(&app, &format!("INSERT INTO structure_zones (id, site_id, floor_id, name, created_at, updated_at) VALUES ({n}, {n}, {n}, 'Z', 0, 0)")).await;
        exec(&app, &format!("INSERT INTO structure_device_zones (kind, device_id, zone_id, assigned_at) VALUES ('hardware', {n}, {n}, 0)")).await;
    }
    let global = token(&app, "gina", "Worker").await;
    for key in ["it:AA:AA:AA:AA:AA:01", "it:BB:BB:BB:BB:BB:02", "snmp:1"] {
        let (status, _) = call(&app, &global, "POST", BASE, Some(json!({"asset_key": key, "state": "ok"}))).await;
        assert_eq!(status, StatusCode::CREATED);
    }
    exec(&app, "INSERT INTO users (username, password, role, scope, assigned_location) VALUES ('luca', 'x', 'Worker', 'Local', 'Hannover')").await;
    let local = omnia_backend_rust::sessions::create(&app.pool, "luca", "Worker", "10.99.0.7").await.unwrap();

    let (status, list) = call(&app, &local, "GET", BASE, None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let keys: Vec<&str> = list["items"].as_array().unwrap().iter().map(|i| i["asset_key"].as_str().unwrap()).collect();
    assert_eq!(keys, ["it:AA:AA:AA:AA:AA:01"]);
    assert_eq!(list["total"], 1);

    let (status, _) = call(&app, &local, "POST", BASE, Some(json!({"asset_key": "it:BB:BB:BB:BB:BB:02", "state": "ok"}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(&app, &local, "POST", BASE, Some(json!({"asset_key": "snmp:1", "state": "ok"}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(&app, &local, "POST", BASE, Some(json!({"asset_key": "it:AA:AA:AA:AA:AA:01", "state": "ok"}))).await;
    assert_eq!(status, StatusCode::CREATED);
    let other: i64 = sqlx::query_scalar("SELECT id FROM maintenance_checks WHERE asset_key = 'it:BB:BB:BB:BB:BB:02'").fetch_one(&app.pool).await.unwrap();
    let (status, _) = call(&app, &local, "PUT", &format!("{BASE}/{other}"), Some(json!({"state": "out_of_service"}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_old_register_is_copied_once_with_codes() {
    let app = app("maint-checks-migration").await;
    exec(
        &app,
        "INSERT INTO Valutazioni_Operative_Hardware (ID, MAC_Address, Nome_Asset, Tipo_Asset, Operatore, Reparto, Punteggio_Stabilita, Note_Problema, \
         Stato_Manutenzione, Data_Valutazione) VALUES \
         (1, 'AA:BB:CC:DD:EE:01', 'scanner-1', 'Terminale Rugged', 'mario', 'Logistik / Staplerbereich & Gänge', 5, NULL, 'Voll einsatzbereit', '2025-06-01 10:00:00'), \
         (2, NULL, 'label printer', 'Stampante', 'Anonym / Vor-Ort-Bediener', 'Spedizione', 3, 'paper jam', 'Prüfung empfohlen', '2025-07-02 11:00:00'), \
         (3, 'AA:BB:CC:DD:EE:03', 'pc-3', 'PC Industriale', '', '', 1, NULL, 'Hardware-Austausch / Reparatur erforderlich', '2025-08-03 12:00:00'), \
         (4, 'AA:BB:CC:DD:EE:04', 'odd', 'Topcon', 'anna', NULL, 2, NULL, 'Strange text', '2025-09-04 13:00:00')",
    )
    .await;
    let worker = token(&app, "mario", "Worker").await;
    let (status, list) = call(&app, &worker, "GET", &format!("{BASE}?to=2025-12-31"), None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["total"], 4);
    let by_date = |date: &str| list["items"].as_array().unwrap().iter().find(|i| i["checked_on"] == date).unwrap().clone();

    let first = by_date("2025-06-01");
    assert_eq!((first["asset_key"].as_str(), first["state"].as_str(), first["category"].as_str()), (Some("it:AA:BB:CC:DD:EE:01"), Some("ok"), Some("mobile")));
    assert_eq!(first["area"], Value::Null, "the old default department is not data");
    assert_eq!((first["operator"].as_str(), first["score"].as_i64(), first["migrated"].as_bool()), (Some("mario"), Some(5), Some(true)));
    assert_eq!(first["updated_at"], "2025-06-01T10:00:00Z", "the old time, written like the new rows");

    let second = by_date("2025-07-02");
    assert_eq!(second["asset_key"], Value::Null, "no MAC, no key");
    assert_eq!(second["notes"], "[label printer]\npaper jam", "the name is kept in the notes");
    assert_eq!((second["state"].as_str(), second["category"].as_str()), (Some("check_recommended"), Some("printer")));
    assert_eq!((second["operator"].clone(), second["area"].as_str()), (Value::Null, Some("Spedizione")));

    let third = by_date("2025-08-03");
    assert_eq!((third["state"].as_str(), third["category"].as_str(), third["operator"].clone()), (Some("out_of_service"), Some("computer"), Value::Null));

    let fourth = by_date("2025-09-04");
    assert_eq!((fourth["state"].as_str(), fourth["category"].as_str()), (Some("out_of_service"), Some("other")), "unknown text: from the score");
    assert_eq!(fourth["notes"], "[Strange text]");

    // the old table and its route are untouched
    assert_eq!(count(&app, "SELECT COUNT(*) FROM Valutazioni_Operative_Hardware").await, 4);
    let (status, old) = call(&app, &worker, "GET", "/api/fleet/maintenance/evaluations", None).await;
    assert_eq!((status, old["evaluations"].as_array().map(Vec::len)), (StatusCode::OK, Some(4)));

    // run twice: nothing copied again; a deleted migrated check does not come back
    let boss = token(&app, "boss", "Administrator").await;
    let first_id = first["id"].as_i64().unwrap();
    let (status, _) = call(&app, &boss, "DELETE", &format!("{BASE}/{first_id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    call(&app, &worker, "GET", BASE, None).await;
    omnia_backend_rust::maintenance::checks::ensure_schema(&app.pool).await.unwrap();
    assert_eq!(count(&app, "SELECT COUNT(*) FROM maintenance_checks").await, 3);
    // even without the marker the old IDs keep the copy free of duplicates
    exec(&app, "DELETE FROM system_settings WHERE key = 'maintenance_checks_migrated'").await;
    omnia_backend_rust::maintenance::checks::ensure_schema(&app.pool).await.unwrap();
    assert_eq!(count(&app, "SELECT COUNT(*) FROM maintenance_checks WHERE legacy_id IN (2, 3, 4)").await, 3);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM maintenance_checks").await, 4);
}

#[tokio::test]
async fn a_persons_checks_are_exported_and_pseudonymised() {
    let app = app("maint-checks-privacy").await;
    let worker = token(&app, "mario", "Worker").await;
    let boss = token(&app, "boss", "Administrator").await;
    let (status, created) = call(&app, &worker, "POST", BASE, Some(json!({"asset_key": "it:AA", "state": "ok"}))).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = created["item"]["id"].as_i64().unwrap();
    // someone else edits a check carried out by mario
    let (status, _) = call(&app, &boss, "PUT", &format!("{BASE}/{id}"), Some(json!({"score": 4}))).await;
    assert_eq!(status, StatusCode::OK);

    let (status, doc) = call(&app, &boss, "POST", "/api/privacy/person/export", Some(json!({"username": "mario"}))).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let record = doc["records"].as_array().unwrap().iter().find(|r| r["table"] == "maintenance_checks").expect("checks in the export").clone();
    assert_eq!(record["rows"]["rows"][0]["id"].as_i64(), Some(id));

    let (status, report) = call(&app, &boss, "POST", "/api/privacy/person/erase", Some(json!({"username": "mario", "confirm": "mario"}))).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let pseudonym = report["pseudonym"].as_str().unwrap().to_string();
    let (operator, created_by, updated_by): (String, String, String) =
        sqlx::query_as("SELECT operator, created_by, updated_by FROM maintenance_checks WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!((operator.as_str(), created_by.as_str(), updated_by.as_str()), (pseudonym.as_str(), pseudonym.as_str(), "boss"));
}
