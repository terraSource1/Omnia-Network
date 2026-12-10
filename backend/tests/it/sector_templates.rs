// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19e, part A: the templates of logistics, manufacturing and corporate sites, served and
//! applied like the hospital's (idempotent apply with true counts, area keys prefixed by the
//! sector), the hospital template unchanged beside them, and the area of a department edit.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{session_with_user, TestApp, LAN_CLIENT};
use serde_json::{json, Value};
use tower::ServiceExt;

const EXTRA_SCHEMA: &[&str] = &[
    "CREATE TABLE Settori_Aziendali (ID INTEGER PRIMARY KEY AUTOINCREMENT, Nome TEXT NOT NULL UNIQUE, Codice TEXT, \
     Tipo TEXT DEFAULT 'Staplergang', Descrizione TEXT, Icona TEXT DEFAULT '🚜', tenant_id TEXT DEFAULT 'default', \
     facility_type TEXT DEFAULT 'universal', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE departments (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL)",
];

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    for statement in EXTRA_SCHEMA {
        sqlx::query(statement).execute(&app.pool).await.unwrap();
    }
    app
}

async fn call(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let builder = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    let request = match body {
        Some(b) => builder.header("content-type", "application/json").body(Body::from(b.to_string())).unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 22).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn count(app: &TestApp, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&app.pool).await.unwrap()
}

fn departments(template: &Value) -> Vec<Value> {
    template["areas"].as_array().unwrap().iter().flat_map(|a| a["departments"].as_array().unwrap().clone()).collect()
}

#[tokio::test]
async fn every_sector_applies_idempotently_with_true_counts() {
    let app = app("sector-apply").await;
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    let worker = session_with_user(&app.pool, "picker", "Worker").await;

    for (sector, facility, first_area, sets) in [
        ("logistics", "logistics", "logistics:inbound", ["distribution_centre", "small_warehouse", "cross_dock"]),
        ("manufacturing", "manufacturing", "manufacturing:production", ["factory", "workshop", "process_plant"]),
        ("corporate", "corporate", "corporate:reception", ["office_building", "small_office", "campus"]),
    ] {
        let template_path = format!("/api/fleet/vertical-presets/{sector}/template?lang=de");
        let apply_path = format!("/api/fleet/vertical-presets/{sector}/apply");
        let (status, template) = call(&app, &worker, "GET", &template_path, None).await;
        assert_eq!(status, StatusCode::OK, "{sector}");
        assert_eq!(template["sets"], json!(sets));
        assert_eq!(template["areas"][0]["key"], first_area);
        let all = departments(&template);
        assert!((15..=30).contains(&all.len()), "{sector}: {}", all.len());
        let equipment = template["equipment"].as_array().unwrap();
        assert!((15..=35).contains(&equipment.len()), "{sector}");
        let prefix = format!("{sector}:");
        assert!(equipment.iter().flat_map(|e| e["areas"].as_array().unwrap()).all(|a| a.as_str().unwrap().starts_with(&prefix)));

        // the whole template, rooms included
        let keys: Vec<Value> = all.iter().map(|d| d["key"].clone()).collect();
        let rooms: i64 = all.iter().map(|d| d["rooms"].as_array().unwrap().len() as i64).sum();
        let before = count(&app, "SELECT COUNT(*) FROM Settori_Aziendali").await;
        let ask = json!({ "lang": "de", "departments": keys, "rooms": true });
        let (status, body) = call(&app, &admin, "POST", &apply_path, Some(ask.clone())).await;
        assert_eq!(status, StatusCode::OK, "{sector}: {body}");
        assert_eq!(body["sectors_created"].as_i64(), Some(all.len() as i64), "{sector}");
        assert_eq!(body["sectors_existing"], 0, "{sector}: no department shared with another template");
        assert_eq!(body["rooms_created"].as_i64(), Some(rooms), "{sector}");
        assert_eq!(count(&app, "SELECT COUNT(*) FROM Settori_Aziendali").await - before, all.len() as i64);
        let stored: Vec<(String, String, String)> =
            sqlx::query_as("SELECT Codice, area, facility_type FROM Settori_Aziendali WHERE facility_type = ? ORDER BY ID")
                .bind(facility)
                .fetch_all(&app.pool)
                .await
                .unwrap();
        assert_eq!(stored.len(), all.len());
        for ((code, area, _), dept) in stored.iter().zip(&all) {
            assert_eq!(code, &dept["key"].as_str().unwrap().to_uppercase(), "template order");
            assert!(area.starts_with(&prefix) && template["areas"].as_array().unwrap().iter().any(|a| a["key"] == area.as_str()), "{area}");
        }
        let setting: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'facility_type'").fetch_one(&app.pool).await.unwrap();
        assert_eq!(setting, facility);

        // the same apply again creates nothing and says so
        let (status, again) = call(&app, &admin, "POST", &apply_path, Some(ask)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            (again["sectors_created"].as_i64(), again["sectors_existing"].as_i64(), again["rooms_created"].as_i64()),
            (Some(0), Some(all.len() as i64), Some(0)),
            "{sector}"
        );

        // refusals: a key of another sector is unknown here; a Worker cannot apply
        let (status, body) = call(&app, &admin, "POST", &apply_path, Some(json!({ "departments": ["er"] }))).await;
        assert_eq!((status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("unknown_department")));
        let (status, _) = call(&app, &worker, "POST", &apply_path, Some(json!({ "departments": [keys[0]] }))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{sector}: a Worker cannot apply the template");
    }
    assert_eq!(count(&app, "SELECT COUNT(*) FROM Asset_Hardware").await, 0, "no device is created");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM departments").await, count(&app, "SELECT COUNT(*) FROM Settori_Aziendali").await);
}

#[tokio::test]
async fn the_hospital_template_is_unchanged_and_areas_are_validated() {
    let app = app("sector-hospital").await;
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;

    // the hospital keeps its bare area keys and its 19b answer
    let (status, hospital) = call(&app, &admin, "GET", "/api/fleet/vertical-presets/hospital/template?lang=en", None).await;
    assert_eq!(status, StatusCode::OK);
    let mut keys: Vec<&str> = hospital.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["areas", "equipment", "lang", "sets", "status", "version"]);
    let areas: Vec<&str> = hospital["areas"].as_array().unwrap().iter().map(|a| a["key"].as_str().unwrap()).collect();
    assert_eq!(areas, ["emergency", "wards", "critical", "surgery", "diagnostics", "outpatient", "technical"]);
    let icons: Vec<&str> = hospital["areas"].as_array().unwrap().iter().map(|a| a["icon"].as_str().unwrap()).collect();
    assert_eq!(icons, ["🚑", "🛏️", "💓", "🩺", "🩻", "🏥", "⚙️"]);
    assert_eq!(hospital["sets"], json!(["full", "clinic", "polyclinic"]));
    assert_eq!(hospital["areas"][0]["departments"][0]["key"], "er");
    assert!(hospital["equipment"].as_array().unwrap().iter().all(|e| e["areas"].as_array().unwrap().iter().all(|a| !a.as_str().unwrap().contains(':'))));
    let (_, body) = call(&app, &admin, "POST", "/api/fleet/vertical-presets/hospital/apply", Some(json!({ "lang": "en", "departments": ["er"] }))).await;
    assert_eq!(body["sectors_created"], 1);
    let (area, facility): (String, String) = sqlx::query_as("SELECT area, facility_type FROM Settori_Aziendali WHERE Codice = 'ER'").fetch_one(&app.pool).await.unwrap();
    assert_eq!((area.as_str(), facility.as_str()), ("emergency", "healthcare"));

    // a department edit takes the stored area keys of every sector, nothing else
    sqlx::query("INSERT INTO Settori_Aziendali (Nome, Codice) VALUES ('Lager', 'LAGER')").execute(&app.pool).await.unwrap();
    let id: i64 = sqlx::query_scalar("SELECT ID FROM Settori_Aziendali WHERE Codice = 'LAGER'").fetch_one(&app.pool).await.unwrap();
    let path = format!("/api/fleet/sectors/{id}");
    for (area, ok) in [("logistics:storage", true), ("emergency", true), ("corporate:meeting", true), ("storage", false), ("logistics:nope", false), ("hospital:emergency", false)] {
        let (status, body) = call(&app, &admin, "PUT", &path, Some(json!({ "Nome": "Lager", "area": area }))).await;
        assert_eq!(status == StatusCode::OK, ok, "{area}: {body}");
        if ok {
            let stored: String = sqlx::query_scalar("SELECT area FROM Settori_Aziendali WHERE ID = ?").bind(id).fetch_one(&app.pool).await.unwrap();
            assert_eq!(stored, area);
        }
    }
}
