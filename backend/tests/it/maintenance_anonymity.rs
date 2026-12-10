// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19l: an anonymous maintenance evaluation stores no name (an empty operator), a named
//! one keeps the name, and rows saved before stay as they are.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use serde_json::{json, Value};
use tower::ServiceExt;

const TABLE: &str = "CREATE TABLE Valutazioni_Operative_Hardware (ID INTEGER PRIMARY KEY AUTOINCREMENT, MAC_Address TEXT, \
     Nome_Asset TEXT NOT NULL, Tipo_Asset TEXT, Operatore TEXT NOT NULL, Reparto TEXT, Punteggio_Stabilita INTEGER DEFAULT 4, \
     Note_Problema TEXT, Stato_Manutenzione TEXT DEFAULT 'Operativo', Data_Valutazione TIMESTAMP DEFAULT CURRENT_TIMESTAMP)";

async fn save(app: &TestApp, token: &str, body: Value) -> StatusCode {
    let request = Request::post("/api/fleet/maintenance/evaluations")
        .header("content-type", "application/json")
        .header("cookie", format!("omnia_session={token}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    app.from(LAN_CLIENT).oneshot(request).await.unwrap().status()
}

#[tokio::test]
async fn anonymous_evaluations_store_no_name() {
    let app = TestApp::new("maintenance-anonymity").await;
    sqlx::query(TABLE).execute(&app.pool).await.unwrap();
    // the list joins the inventory's connection state
    sqlx::query("ALTER TABLE Asset_Hardware ADD COLUMN Stato_Connessione TEXT").execute(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO Valutazioni_Operative_Hardware (Nome_Asset, Operatore) VALUES ('old', 'Anonym / Vor-Ort-Bediener')")
        .execute(&app.pool)
        .await
        .unwrap();
    let token = session_with_user(&app.pool, "mario.worker", "Worker").await;

    for (name, operator) in [("missing", None), ("empty", Some(json!(""))), ("blank", Some(json!("   "))), ("null", Some(Value::Null))] {
        let mut body = json!({ "Nome_Asset": name, "Punteggio_Stabilita": 4 });
        if let Some(operator) = operator {
            body["Operatore"] = operator;
        }
        assert_eq!(save(&app, &token, body).await, StatusCode::OK, "{name}");
    }
    assert_eq!(save(&app, &token, json!({ "Nome_Asset": "named", "Operatore": "mario.worker" })).await, StatusCode::OK);

    let stored: Vec<(String, String)> =
        sqlx::query_as("SELECT Nome_Asset, Operatore FROM Valutazioni_Operative_Hardware ORDER BY ID").fetch_all(&app.pool).await.unwrap();
    assert_eq!(
        stored,
        [("old", "Anonym / Vor-Ort-Bediener"), ("missing", ""), ("empty", ""), ("blank", ""), ("null", ""), ("named", "mario.worker")]
            .map(|(a, b)| (a.to_string(), b.to_string()))
    );
    // nothing in the stored row names the user who saved an anonymous evaluation
    let anonymous: Vec<String> = sqlx::query_scalar("SELECT COALESCE(Note_Problema, '') || Operatore || COALESCE(Reparto, '') FROM Valutazioni_Operative_Hardware WHERE Nome_Asset != 'named'")
        .fetch_all(&app.pool)
        .await
        .unwrap();
    assert!(anonymous.iter().all(|row| !row.contains("mario")), "{anonymous:?}");

    let admin = session_with_user(&app.pool, "admin", "Administrator").await;
    let request = Request::get("/api/fleet/maintenance/evaluations").header("cookie", format!("omnia_session={admin}")).body(Body::empty()).unwrap();
    let listed = json_body(app.from(LAN_CLIENT).oneshot(request).await.unwrap()).await;
    let operators: Vec<&str> = listed["evaluations"].as_array().unwrap().iter().map(|e| e["Operatore"].as_str().unwrap()).collect();
    assert_eq!(operators.iter().filter(|o| o.is_empty()).count(), 4, "{listed}");
}
