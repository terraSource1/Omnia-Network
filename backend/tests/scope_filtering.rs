// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Server-side scope (session 10): a Local user of site X never receives rows of site Y from a
//! list, detail, export or report; Global users and Administrators see everything; routes
//! with network-wide data answer 403 `scope_not_allowed` to a Local user.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{TestApp, LAN_CLIENT};
use omnia_backend_rust::access_control;
use omnia_backend_rust::scope_rules::{FILTERED, FREE, NETWORK_WIDE};
use omnia_backend_rust::sessions;
use tower::ServiceExt;

/// Every route below Admin is classified once, so a new route is a decision, not a default.
#[test]
fn every_route_below_admin_is_classified() {
    let listed = include_str!("route_levels.txt");
    let mut unclassified = Vec::new();
    for line in listed.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let [method, path, level] = parts[..] else { continue };
        if level == "Admin" || level == "Public" {
            continue;
        }
        let entry = (method, path);
        let hits = [FILTERED, FREE, NETWORK_WIDE].iter().filter(|list| list.contains(&entry)).count();
        if hits != 1 {
            unclassified.push(format!("{line} ({hits} lists)"));
        }
    }
    assert!(unclassified.is_empty(), "classify these routes in src/scope_rules.rs: {unclassified:#?}");
}

const SITE_X: &str = "Hannover";
const SITE_Y: &str = "Milano";

/// Two sites, one zone each, one inventory device in each (X: id 1, Y: id 2), an alarm,
/// a threat, a quarantine row, a disconnection, an evaluation, a print job, a calendar item
/// and a scan result per site, and an OT entry per site.
async fn two_sites(app: &TestApp) {
    let pool = &app.pool;
    omnia_backend_rust::structure::store::ensure_tables(pool).await.unwrap();
    omnia_backend_rust::ot_assets::ensure_table(pool).await.unwrap();
    let statements = [
        "DROP TABLE Asset_Hardware",
        "CREATE TABLE Asset_Hardware (ID INTEGER PRIMARY KEY, Nome TEXT, Tipo_Dispositivo TEXT, Reparto TEXT, MAC_Address TEXT, IP_Address TEXT, \
         Stato_Manutenzione TEXT DEFAULT 'Operativo', Stato_Connessione TEXT DEFAULT 'Connesso', Ultimo_MAC_AP TEXT, Ultimo_RSSI INTEGER DEFAULT -60, \
         Fallimenti_Ping INTEGER DEFAULT 0, Ultimo_Ping TEXT, Latenza_ms REAL DEFAULT 0, Porta_Servizio_Stato TEXT, Dettaglio_Servizio TEXT, \
         Conflitto_IP_Rilevato INTEGER DEFAULT 0, Stampante_Associata TEXT, Stampante_IP TEXT, Stampante_Porta INTEGER, Stampante_Modello TEXT, \
         Note TEXT, created_at TEXT, Connesso_Da TEXT, Tempo_Online_Pre_Errore INTEGER, Conteggio_Disconnessioni INTEGER, Ultima_Disconnessione TEXT)",
        "INSERT INTO Asset_Hardware (ID, Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Ultimo_MAC_AP) VALUES \
         (1, 'scanner-x', 'Scanner', 'Logistica', 'AA:AA:AA:AA:AA:01', '10.1.0.1', 'AP:X'), \
         (2, 'scanner-y', 'Scanner', 'Logistica', 'BB:BB:BB:BB:BB:02', '10.2.0.2', 'AP:Y')",
        "CREATE TABLE Access_Points (MAC_AP TEXT PRIMARY KEY, Nome_Fisico TEXT, Zona TEXT, Stato TEXT, Note TEXT)",
        "INSERT INTO Access_Points VALUES ('AP:X', 'ap-x', 'z', 'Online', ''), ('AP:Y', 'ap-y', 'z', 'Online', '')",
        "CREATE TABLE Log_Rete_Terminali (ID INTEGER PRIMARY KEY, MAC_Address TEXT, MAC_AP TEXT, Potenza_Segnale INTEGER, Timestamp TEXT, Stato TEXT)",
        "INSERT INTO Log_Rete_Terminali (MAC_Address, MAC_AP, Stato) VALUES ('AA:AA:AA:AA:AA:01', 'AP:X', 'Connesso'), ('BB:BB:BB:BB:BB:02', 'AP:Y', 'Connesso')",
        "CREATE TABLE Allarmi_Rete (ID INTEGER PRIMARY KEY, MAC_Address TEXT, Asset_Nome TEXT, Reparto TEXT, Tipo_Allarme TEXT, Severita TEXT, \
         Messaggio TEXT, Dettagli TEXT, Timestamp TEXT, Risolto INTEGER DEFAULT 0)",
        "INSERT INTO Allarmi_Rete (ID, MAC_Address, Asset_Nome, Tipo_Allarme, Messaggio) VALUES (1, 'AA:AA:AA:AA:AA:01', 'scanner-x', 't', 'm'), \
         (2, 'BB:BB:BB:BB:BB:02', 'scanner-y', 't', 'm')",
        "INSERT INTO Network_Threats (threat_type, source_ip, source_mac) VALUES ('x', '10.1.0.1', 'AA:AA:AA:AA:AA:01'), ('y', '10.2.0.2', 'BB:BB:BB:BB:BB:02')",
        "CREATE TABLE Quarantined_Devices (mac_address TEXT PRIMARY KEY, ip_address TEXT, hostname TEXT, vendor TEXT, reason TEXT, action_type TEXT, \
         switch_port TEXT, isolated_at TEXT, isolated_by TEXT)",
        "INSERT INTO Quarantined_Devices (mac_address, ip_address) VALUES ('AA:AA:AA:AA:AA:01', '10.1.0.1'), ('BB:BB:BB:BB:BB:02', '10.2.0.2')",
        "CREATE TABLE Log_Disconnessioni_Muletti (ID INTEGER PRIMARY KEY, MAC_Address TEXT, Nome_Mezzo TEXT, Reparto_Corsia TEXT, IP_Address TEXT, \
         MAC_AP TEXT, Nome_AP TEXT, Data_Inizio_Online TEXT, Data_Disconnessione TEXT, Durata_Online_Secondi INTEGER DEFAULT 0, \
         Durata_Online_Formattata TEXT, Numero_Disconnessioni_Totali INTEGER, Causa_Rilevata TEXT)",
        "INSERT INTO Log_Disconnessioni_Muletti (MAC_Address, Nome_Mezzo) VALUES ('AA:AA:AA:AA:AA:01', 'scanner-x'), ('BB:BB:BB:BB:BB:02', 'scanner-y')",
        "CREATE TABLE Valutazioni_Operative_Hardware (ID INTEGER PRIMARY KEY, MAC_Address TEXT, Nome_Asset TEXT, Tipo_Asset TEXT, Operatore TEXT, \
         Reparto TEXT, Punteggio_Stabilita INTEGER DEFAULT 4, Note_Problema TEXT, Stato_Manutenzione TEXT, Data_Valutazione TEXT)",
        "INSERT INTO Valutazioni_Operative_Hardware (ID, MAC_Address, Nome_Asset, Operatore) VALUES (1, 'AA:AA:AA:AA:AA:01', 'scanner-x', 'o'), \
         (2, 'BB:BB:BB:BB:BB:02', 'scanner-y', 'o')",
        "CREATE TABLE Log_Stampe_Rete (ID INTEGER PRIMARY KEY, Terminale_Nome TEXT, Terminale_IP TEXT, Terminale_MAC TEXT, Stampante_Nome TEXT, \
         Stampante_IP TEXT, Stampante_Porta INTEGER, Tipo_Lavoro TEXT, Byte_Inviati INTEGER, Latenza_ms REAL, Stato TEXT, Dettaglio TEXT, Timestamp TEXT)",
        "INSERT INTO Log_Stampe_Rete (Terminale_Nome, Terminale_IP, Terminale_MAC, Stampante_Nome, Stampante_IP) VALUES \
         ('scanner-x', '10.1.0.1', 'AA:AA:AA:AA:AA:01', 'p', '10.1.0.9'), ('scanner-y', '10.2.0.2', 'BB:BB:BB:BB:BB:02', 'p', '10.2.0.9')",
        "CREATE TABLE Settori_Aziendali (ID INTEGER PRIMARY KEY, Nome TEXT, Codice TEXT)",
        "INSERT INTO Settori_Aziendali (Nome) VALUES ('Logistica')",
        "CREATE TABLE warehouses (id INTEGER PRIMARY KEY, name TEXT NOT NULL, city TEXT NOT NULL)",
        "INSERT INTO warehouses (name, city) VALUES ('Magazzino X', 'Hannover'), ('Magazzino Y', 'Milano')",
        "CREATE TABLE scheduled_scans (id INTEGER PRIMARY KEY, title TEXT, item_type TEXT DEFAULT 'scan', scan_type TEXT, target TEXT, department TEXT DEFAULT '', \
         scheduled_date TEXT, scheduled_time TEXT, location TEXT, status TEXT, notes TEXT, recurrence TEXT, created_at TEXT, updated_at TEXT, \
         device_filter TEXT, send_email INTEGER, recipient_email TEXT, created_by TEXT, priority TEXT, last_run_timestamp TEXT)",
        "INSERT INTO scheduled_scans (id, title, scheduled_date, scheduled_time, location) VALUES (1, 'scan-x', '2026-11-05', '10:00', 'Hannover'), \
         (2, 'scan-y', '2026-11-05', '10:00', 'Milano'), (3, 'scan-all', '2026-11-05', '10:00', 'Tutte')",
        "CREATE TABLE scheduled_scan_results (id INTEGER PRIMARY KEY, schedule_id INTEGER, execution_timestamp TEXT, scan_title TEXT, scan_type TEXT, \
         department TEXT, location TEXT, devices_json TEXT)",
        "INSERT INTO scheduled_scan_results (id, scan_title, scan_type, location, devices_json) VALUES (1, 'res-x', 'globale', 'Hannover', '[]'), \
         (2, 'res-y', 'globale', 'Milano', '[]')",
        "INSERT INTO ot_assets (id, ip, protocols, source, first_seen, last_seen) VALUES (1, '10.1.0.50', 'modbus', 'flow', 'a', 'a'), \
         (2, '10.2.0.50', 'modbus', 'flow', 'a', 'a')",
    ];
    for statement in statements {
        sqlx::query(statement).execute(pool).await.unwrap_or_else(|e| panic!("{statement}: {e}"));
    }
    for (site, n) in [(SITE_X, 1), (SITE_Y, 2)] {
        let s = |sql: String| async move { sqlx::query(&sql).execute(pool).await.unwrap() };
        s(format!("INSERT INTO structure_sites (id, name, legacy_location, created_at, updated_at) VALUES ({n}, 'Sede {n}', '{site}', 0, 0)")).await;
        s(format!("INSERT INTO structure_buildings (id, site_id, name, created_at, updated_at) VALUES ({n}, {n}, 'B', 0, 0)")).await;
        s(format!("INSERT INTO structure_floors (id, building_id, name, created_at, updated_at) VALUES ({n}, {n}, 'F', 0, 0)")).await;
        s(format!("INSERT INTO structure_zones (id, site_id, floor_id, name, created_at, updated_at) VALUES ({n}, {n}, {n}, 'Z', 0, 0)")).await;
        for kind in ["hardware", "ot"] {
            s(format!("INSERT INTO structure_device_zones (kind, device_id, zone_id, assigned_at) VALUES ('{kind}', {n}, {n}, 0)")).await;
        }
    }
}

async fn user(app: &TestApp, name: &str, role: &str, scope: Option<&str>, location: &str, department: &str) -> String {
    sqlx::query("INSERT INTO users (username, password, role, scope, assigned_location, assigned_department) VALUES (?, 'x', ?, ?, ?, ?)")
        .bind(name)
        .bind(role)
        .bind(scope)
        .bind(location)
        .bind(department)
        .execute(&app.pool)
        .await
        .unwrap();
    sessions::create(&app.pool, name, role, "10.99.0.7").await.unwrap()
}

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: &str) -> Response {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    app.from(LAN_CLIENT).oneshot(request).await.unwrap()
}

async fn text(response: Response) -> (StatusCode, String) {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 8 << 20).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// (path, text only site X's rows contain, text only site Y's rows contain)
const LISTS: &[(&str, &str, &str)] = &[
    ("/api/it-assets/overview", "scanner-x", "scanner-y"),
    ("/api/it-assets/devices", "scanner-x", "scanner-y"),
    ("/api/it-assets/export-csv", "scanner-x", "scanner-y"),
    ("/api/it-assets/alarms", "AA:AA:AA:AA:AA:01", "BB:BB:BB:BB:BB:02"),
    ("/api/it-assets/reliability", "scanner-x", "scanner-y"),
    ("/api/it-assets/access-points", "ap-x", "ap-y"),
    ("/api/fleet/muletti/disconnections", "AA:AA:AA:AA:AA:01", "BB:BB:BB:BB:BB:02"),
    ("/api/fleet/maintenance/evaluations", "AA:AA:AA:AA:AA:01", "BB:BB:BB:BB:BB:02"),
    ("/api/fleet/sectors", "scanner-x", "scanner-y"),
    ("/api/printers/jobs/recent", "10.1.0.1", "10.2.0.2"),
    ("/api/calendar/items", "scan-x", "scan-y"),
    ("/api/calendar/results", "res-x", "res-y"),
    ("/api/calendar/export/csv", "scan-x", "scan-y"),
    ("/api/calendar/export/ical", "scan-x", "scan-y"),
    ("/api/security/threats", "AA:AA:AA:AA:AA:01", "BB:BB:BB:BB:BB:02"),
    ("/api/security/quarantined", "AA:AA:AA:AA:AA:01", "BB:BB:BB:BB:BB:02"),
    ("/api/ot/assets", "10.1.0.50", "10.2.0.50"),
    ("/api/warehouses", "Magazzino X", "Magazzino Y"),
];

#[tokio::test]
async fn local_users_see_only_their_site_on_every_list() {
    let app = TestApp::new("scope-lists").await;
    two_sites(&app).await;
    let local = user(&app, "local-x", "Worker", Some("Local"), SITE_X, "Tutti").await;
    let global = user(&app, "global", "Worker", Some("Global"), SITE_X, "Tutti").await;
    let admin = user(&app, "admin", "Administrator", Some("Local"), SITE_Y, "").await;
    for (path, mine, other) in LISTS {
        let (status, body) = text(send(&app, &local, "GET", path, "").await).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        assert!(body.contains(mine), "{path}: the Local user misses its own site: {body}");
        assert!(!body.contains(other), "{path}: the Local user of {SITE_X} sees {SITE_Y}: {body}");
        for token in [&global, &admin] {
            let (status, body) = text(send(&app, token, "GET", path, "").await).await;
            assert_eq!(status, StatusCode::OK, "{path}: {body}");
            assert!(body.contains(mine) && body.contains(other), "{path}: Global and Admin see both sites: {body}");
        }
    }
    // "every site" items cover the other site too: not shown to a Local user
    let (_, body) = text(send(&app, &local, "GET", "/api/calendar/items", "").await).await;
    assert!(!body.contains("scan-all"), "{body}");
}

#[tokio::test]
async fn local_users_reach_no_detail_or_write_of_another_site() {
    let app = TestApp::new("scope-details").await;
    two_sites(&app).await;
    let local = user(&app, "local-x", "Manager", Some("Local"), SITE_X, "").await;
    let refused = [
        ("GET", "/api/calendar/items/2", ""),
        ("GET", "/api/calendar/results/2", ""),
        ("GET", "/api/calendar/results/compare?id1=1&id2=2", ""),
        ("PUT", "/api/it-assets/devices/2", r#"{"Note":"x"}"#),
        ("DELETE", "/api/it-assets/devices/BB:BB:BB:BB:BB:02", ""),
        ("POST", "/api/it-assets/alarms/2/resolve", ""),
        ("DELETE", "/api/fleet/maintenance/evaluations/2", ""),
        ("GET", "/api/printers/pairing/scanner-y", ""),
    ];
    for (method, path, body) in refused {
        let (status, answer) = text(send(&app, &local, method, path, body).await).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {answer}");
    }
    let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM Asset_Hardware WHERE ID = 2").fetch_one(&app.pool).await.unwrap();
    assert_eq!(kept, 1, "the other site's device was not deleted");
    let open: i64 = sqlx::query_scalar("SELECT Risolto FROM Allarmi_Rete WHERE ID = 2").fetch_one(&app.pool).await.unwrap();
    assert_eq!(open, 0, "the other site's alarm stays open");
    // its own site works
    let (status, answer) = text(send(&app, &local, "GET", "/api/calendar/items/1", "").await).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, answer) = text(send(&app, &local, "POST", "/api/it-assets/alarms/1/resolve", "").await).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

#[tokio::test]
async fn reports_are_cut_to_the_scope() {
    let app = TestApp::new("scope-reports").await;
    two_sites(&app).await;
    let local = user(&app, "local-x", "Worker", Some("Local"), SITE_X, "").await;
    let admin = user(&app, "admin", "Administrator", None, "", "").await;
    // the PDFs are compressed: compare the rows they were built from by size instead
    let len = |token: String, path: &'static str| {
        let app = &app;
        async move {
            let (status, body) = text(send(app, &token, "GET", path, "").await).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            body.len()
        }
    };
    for path in ["/api/reports/fleet/inventory/pdf", "/api/reports/fleet/evaluations/pdf"] {
        assert!(len(local.clone(), path).await < len(admin.clone(), path).await, "{path}: the Local report holds fewer rows");
    }
}

#[tokio::test]
async fn departments_narrow_a_local_user_further() {
    let app = TestApp::new("scope-department").await;
    two_sites(&app).await;
    sqlx::query("INSERT INTO Asset_Hardware (ID, Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address) VALUES (3, 'office-x', 'PC', 'Ufficio', 'AA:AA:AA:AA:AA:03', '10.1.0.3')")
        .execute(&app.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO structure_device_zones (kind, device_id, zone_id, assigned_at) VALUES ('hardware', 3, 1, 0)").execute(&app.pool).await.unwrap();
    let logistics = user(&app, "log-x", "Worker", Some("Local"), SITE_X, "Logistica").await;
    let whole_site = user(&app, "all-x", "Worker", Some("Local"), SITE_X, "Tutti").await;
    let (_, body) = text(send(&app, &logistics, "GET", "/api/it-assets/devices", "").await).await;
    assert!(body.contains("scanner-x") && !body.contains("office-x") && !body.contains("scanner-y"), "{body}");
    let (_, body) = text(send(&app, &whole_site, "GET", "/api/it-assets/devices", "").await).await;
    assert!(body.contains("scanner-x") && body.contains("office-x") && !body.contains("scanner-y"), "{body}");
}

#[tokio::test]
async fn network_wide_and_unlisted_routes_refuse_a_local_user() {
    let app = TestApp::new("scope-network-wide").await;
    let local = user(&app, "local-x", "Manager", Some("Local"), SITE_X, "").await;
    let global = user(&app, "global", "Manager", None, SITE_X, "").await;
    for (method, path) in NETWORK_WIDE {
        let uri = path.replace(":framework", "nis2").replace(":scan_id", "1").replace(":target", "10.0.0.1").replace(":kind", "endpoint");
        let uri = regex::Regex::new(r"[:*][a-z_]+").unwrap().replace_all(&uri, "1").into_owned();
        let (status, body) = text(send(&app, &local, method, &uri, "{}").await).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {body}");
        // a route above a Manager's level (the server inventory) is refused by the level first
        let level = access_control::required_level(&method.parse().unwrap(), &uri);
        if level <= access_control::role_level("Manager") {
            assert!(body.contains("scope_not_allowed"), "{method} {uri}: {body}");
        }
    }
    // a Global user is not stopped by the scope (whatever the handler answers on this bare schema)
    let (_, body) = text(send(&app, &global, "GET", "/api/logs/events", "").await).await;
    assert!(!body.contains("scope_not_allowed"), "{body}");
    // a free route answers a Local user
    let (status, body) = text(send(&app, &local, "GET", "/api/auth/session", "").await).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_local_user_without_a_site_sees_nothing() {
    let app = TestApp::new("scope-no-site").await;
    two_sites(&app).await;
    let nowhere = user(&app, "nowhere", "Worker", Some("Local"), "", "").await;
    for path in ["/api/it-assets/devices", "/api/security/threats", "/api/calendar/items", "/api/warehouses"] {
        let (status, body) = text(send(&app, &nowhere, "GET", path, "").await).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        for marker in ["scanner-", "AA:AA", "BB:BB", "scan-x", "scan-y", "Magazzino"] {
            assert!(!body.contains(marker), "{path}: {body}");
        }
    }
}

#[tokio::test]
async fn a_local_user_creating_a_calendar_item_plans_for_its_own_site() {
    let app = TestApp::new("scope-calendar-create").await;
    two_sites(&app).await;
    let local = user(&app, "local-x", "Manager", Some("Local"), SITE_X, "").await;
    // a note: network scans are the Admin's since s20o M3
    let body = r#"{"title":"plan-x","item_type":"agenda_note","scheduled_date":"2026-12-01","scheduled_time":"09:00","location":"Milano"}"#;
    let (status, answer) = text(send(&app, &local, "POST", "/api/calendar/schedule", body).await).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let location: String = sqlx::query_scalar("SELECT location FROM scheduled_scans WHERE title = 'plan-x'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(location, SITE_X);
}

#[tokio::test]
async fn a_session_without_a_user_row_reaches_nothing_unless_admin_level() {
    let app = TestApp::new("scope-no-user-row").await;
    two_sites(&app).await;
    // sessions made outside the user list: no row in `users`
    let orphan = sessions::create(&app.pool, "ghost", "Manager", "10.99.0.7").await.unwrap();
    let (status, body) = text(send(&app, &orphan, "GET", "/api/it-assets/devices", "").await).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body.contains("scanner-x") && !body.contains("scanner-y"), "{body}");
    let (status, body) = text(send(&app, &orphan, "GET", "/api/logs/events", "").await).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let admin = sessions::create(&app.pool, "ghost-admin", "IT Manager", "10.99.0.7").await.unwrap();
    let (status, body) = text(send(&app, &admin, "GET", "/api/it-assets/devices", "").await).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("scanner-x") && body.contains("scanner-y"), "Admin-level roles stay unrestricted: {body}");
}

#[tokio::test]
async fn tutti_shows_the_whole_site_in_the_structure_tree() {
    let app = TestApp::new("scope-tree-tutti").await;
    two_sites(&app).await;
    sqlx::query("UPDATE structure_zones SET department = 'Logistica'").execute(&app.pool).await.unwrap();
    let tutti = user(&app, "tutti-x", "Worker", Some("Local"), SITE_X, "Tutti").await;
    let other_dept = user(&app, "it-x", "Worker", Some("Local"), SITE_X, "IT").await;
    let (status, body) = text(send(&app, &tutti, "GET", "/api/structure/tree", "").await).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Sede 1") && !body.contains("Sede 2"), "{body}");
    assert!(body.contains("\"Z\""), "\"Tutti\" sees the department zones of its site: {body}");
    let (_, body) = text(send(&app, &other_dept, "GET", "/api/structure/tree", "").await).await;
    assert!(!body.contains("\"Z\""), "another department's zone stays hidden: {body}");
}
