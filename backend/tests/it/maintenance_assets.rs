// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20a-man part A: the automatic device list and its signals, on a seeded database with
//! one device of every kind, duplicates by MAC, IP and server name, a restricted user and every
//! signal just above and just below its threshold.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::maintenance::{assets, signals};
use serde_json::Value;
use tower::ServiceExt;

const SITE: &str = "Hannover";

fn ago_local(secs: i64) -> String {
    (chrono::Local::now().naive_local() - chrono::Duration::seconds(secs)).format("%Y-%m-%dT%H:%M:%S").to_string()
}

fn ago_utc(secs: i64) -> String {
    (chrono::Utc::now() - chrono::Duration::seconds(secs)).format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

async fn exec(app: &TestApp, sql: &str) {
    sqlx::query(sql).execute(&app.pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
}

/// One device of every kind; duplicates: IoT camera = PC by MAC, SNMP printer = inventory
/// printer by IP, SSH server = agent 1 by name, biomedical product 2 = inventory row 4 by link.
async fn seeded(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    let templates = app.root.join(omnia_backend_rust::snmp::templates::TEMPLATES_DIR);
    std::fs::create_dir_all(&templates).unwrap();
    for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/rules/snmp_templates")).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), templates.join(entry.file_name())).unwrap();
    }
    let pool = &app.pool;
    omnia_backend_rust::structure::store::ensure_tables(pool).await.unwrap();
    omnia_backend_rust::iot::db::ensure_manual_columns(pool).await.unwrap();
    omnia_backend_rust::snmp::store::ensure_tables(pool).await.unwrap();
    omnia_backend_rust::host_inventory::db::ensure_schema(pool).await.unwrap();
    omnia_backend_rust::winrm::ensure_tables(pool).await.unwrap();
    omnia_backend_rust::endpoint_agents::ensure_tables(pool).await.unwrap();
    omnia_backend_rust::endpoint_inventory::ensure_tables(pool).await.unwrap();
    omnia_backend_rust::biomed::db::ensure_schema(pool).await.unwrap();
    omnia_backend_rust::ot_assets::ensure_table(pool).await.unwrap();
    omnia_backend_rust::vuln::store::ensure_tables(pool).await.unwrap();
    let now = omnia_backend_rust::util_time::now_secs();
    let statements = [
        "DROP TABLE Asset_Hardware".to_string(),
        "CREATE TABLE Asset_Hardware (ID INTEGER PRIMARY KEY, Nome TEXT, Tipo_Dispositivo TEXT, Reparto TEXT, MAC_Address TEXT, IP_Address TEXT, \
         Stato_Manutenzione TEXT DEFAULT 'Operativo', Stato_Connessione TEXT DEFAULT 'Connesso', Ultimo_Ping TEXT)"
            .into(),
        "INSERT INTO Asset_Hardware (ID, Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Connessione, Stato_Manutenzione) VALUES \
         (1, 'pc-1', 'PC Fisso', 'Ufficio', 'aa-aa-aa-aa-aa-01', '10.1.0.1', 'Connesso', 'Operativo'), \
         (2, 'printer-x', 'Stampante Etichette', 'Magazzino', 'AA:AA:AA:AA:AA:02', '10.1.0.2', 'Disconnesso', 'Operativo'), \
         (3, 'old-pc', 'PC Fisso', 'Ufficio', 'AA:AA:AA:AA:AA:03', '10.1.0.3', 'Connesso', 'Dismesso'), \
         (4, 'monitor-icu', 'Monitor Parametrico', 'ICU', 'AA:AA:AA:AA:AA:04', '10.1.0.4', 'Connesso', 'Operativo')"
            .into(),
        "INSERT INTO iot_devices (mac, ip, category, vendor, model, is_iot, first_seen) VALUES \
         ('CC:CC:CC:CC:CC:10', '10.3.0.10', 'camera', 'Axis', 'M3045', 1, 'x'), \
         ('AA:AA:AA:AA:AA:01', '10.1.0.1', 'computer', '', '', 1, 'x'), \
         ('CC:CC:CC:CC:CC:11', '10.3.0.11', 'computer', '', '', 0, 'x')"
            .into(),
        format!(
            "INSERT INTO snmp_devices (id, name, ip, version, created_at, template_id, last_status, last_poll_at, last_values_json) VALUES \
             (1, 'printer-snmp', '10.1.0.2', 'v2c', 'x', 'printer', 'ok', {now}, \
              '{{\"metrics\": {{\"printer.consumable.1.1.percent\": 10, \"printer.consumable.1.2.percent\": 50, \"printer.status.1\": 3, \
                \"printer.device_status.1\": 5}}, \"labels\": {{\"1.1\": \"Black Toner\"}}}}'), \
             (2, 'core-switch', '10.4.0.1', 'v2c', 'x', 'switch', 'ok', {now}, '{{}}'), \
             (3, 'printer-ok', '10.4.0.3', 'v2c', 'x', 'printer', 'ok', {now}, \
              '{{\"metrics\": {{\"printer.consumable.1.1.percent\": 10.1, \"printer.status.1\": 3, \"printer.device_status.1\": 2, \
                \"printer.device_status.2\": 5}}}}')"
        ),
        format!(
            "INSERT INTO ssh_hosts (id, name, address, username, host_key, created_at, created_by) VALUES \
             (1, 'web', '10.5.0.5', 'omnia', 'k', '{d}', 'admin'), (2, 'db', '10.5.0.6', 'omnia', 'k', '{d}', 'admin'), \
             (3, 'cache', '10.5.0.7', 'omnia', 'k', '{d}', 'admin')",
            d = ago_utc(86_400)
        ),
        format!(
            "INSERT INTO host_inventory_meta (source_kind, source_id, hostname, collected_at) VALUES \
             ('ssh', 1, 'web01.example', '{fresh}'), ('ssh', 2, 'db01', '{old}'), ('ssh', 3, 'cache01', '{fresh}')",
            fresh = ago_utc(719 * 60),
            old = ago_utc(721 * 60)
        ),
        "INSERT INTO host_security_updates (source_kind, source_id, package) VALUES ('ssh', 1, 'openssl'), ('ssh', 1, 'libc6')".into(),
        format!("INSERT INTO winrm_hosts (id, name, host, username, password_sealed, created_at, last_checked_at, last_ok) VALUES (1, 'win-pc', '10.6.0.6', 'u', 'x', {now}, {now}, 0)"),
        format!(
            "INSERT INTO endpoint_agents (id, hostname, os, token_hash, enrolled_at, last_seen, last_ip) VALUES \
             (1, 'WEB01.example', 'linux', 'h1', {}, {}, '10.9.9.9'), (2, 'laptop-a', 'windows', 'h2', {}, {}, '10.7.0.7'), \
             (3, 'gone', 'windows', 'h3', 0, 0, '10.7.0.8')",
            now - 86_400.0,
            now - 601.0,
            now - 86_400.0,
            now - 599.0
        ),
        "UPDATE endpoint_agents SET revoked = 1 WHERE id = 3".into(),
        format!("INSERT INTO endpoint_inventory (agent_id, data_json, updated_at) VALUES (2, '{{\"hardware\": {{\"manufacturer\": \"Lenovo\", \"model\": \"T14\", \"macs\": [\"DD:DD:DD:DD:DD:01\"]}}}}', {now})"),
        format!(
            "INSERT INTO endpoint_status_samples (agent_id, ts, disks_json, services_json) VALUES \
             (2, {}, '[{{\"mount\": \"C:\\\\\", \"used_gb\": 99, \"total_gb\": 100}}]', '[]'), \
             (2, {}, '[{{\"mount\": \"C:\\\\\", \"used_gb\": 90, \"total_gb\": 100}}]', '[]'), \
             (1, {}, '[{{\"mount\": \"/\", \"used_gb\": 89.9, \"total_gb\": 100}}]', '[]')",
            now - 600.0,
            now - 60.0,
            now - 60.0
        ),
        "INSERT INTO biomed_assets (id, name, vendor, model, created_at, updated_at) VALUES (1, 'ventilator', 'Draeger', 'Evita', 'x', 'x')".into(),
        "INSERT INTO biomed_assets (id, name, hardware_id, created_at, updated_at) VALUES (2, 'icu-monitor', 4, 'x', 'x')".into(),
        "INSERT INTO biomed_assets (id, name, status, created_at, updated_at) VALUES (3, 'retired-pump', 'retired', 'x', 'x')".into(),
        "INSERT INTO ot_assets (id, ip, name, brand, source, first_seen, last_seen) VALUES (1, '10.8.0.1', 'plc-1', 'Siemens', 'flow', 'a', '2026-11-01T10:00:00')".into(),
        format!(
            "INSERT INTO vuln_findings (asset_kind, asset_id, cve_id, product, version, severity, kev, source, found_at, distro_may_have_patched) VALUES \
             ('agent', 2, 'CVE-2026-0001', 'p', '1', 'HIGH', 1, 'nvd', {now}, 0), \
             ('agent', 2, 'CVE-2026-0001', 'p', '1', 'HIGH', 1, 'osv', {now}, 0), \
             ('ssh', 1, 'CVE-2026-0002', 'openssl', '3', 'CRITICAL', 1, 'nvd', {now}, 1), \
             ('iot', 1, 'CVE-2026-0003', 'cam', '1', 'MEDIUM', 0, 'nvd', {now}, 0)"
        ),
        "CREATE TABLE Log_Disconnessioni_Muletti (ID INTEGER PRIMARY KEY, MAC_Address TEXT, Nome_Mezzo TEXT, Data_Disconnessione TEXT)".into(),
    ];
    for sql in &statements {
        exec(&app, sql).await;
    }
    // PC 1: five disconnections in the window (one spelled the way SQLite's default writes it);
    // the printer: four in the window, one older than seven days
    for i in 0..5 {
        let at = if i == 0 { (chrono::Local::now().naive_local() - chrono::Duration::hours(30)).format("%Y-%m-%d %H:%M:%S").to_string() } else { ago_local(3600 * i) };
        exec(&app, &format!("INSERT INTO Log_Disconnessioni_Muletti (MAC_Address, Nome_Mezzo, Data_Disconnessione) VALUES ('AA:AA:AA:AA:AA:01', 'pc-1', '{at}')")).await;
    }
    for at in [ago_local(60), ago_local(120), ago_local(180), ago_local(240), ago_local(8 * 86_400)] {
        exec(&app, &format!("INSERT INTO Log_Disconnessioni_Muletti (MAC_Address, Nome_Mezzo, Data_Disconnessione) VALUES ('AA:AA:AA:AA:AA:02', 'printer-x', '{at}')")).await;
    }
    // two sites (with one site, every device not placed would belong to it): PC 1 placed in the
    // user's site, the ICU monitor and the PLC in the other one
    for (n, site) in [(1, SITE), (2, "Milano")] {
        for sql in [
            format!("INSERT INTO structure_sites (id, name, legacy_location, created_at, updated_at) VALUES ({n}, 'Sede {n}', '{site}', 0, 0)"),
            format!("INSERT INTO structure_buildings (id, site_id, name, created_at, updated_at) VALUES ({n}, {n}, 'B', 0, 0)"),
            format!("INSERT INTO structure_floors (id, building_id, name, created_at, updated_at) VALUES ({n}, {n}, 'F', 0, 0)"),
            format!("INSERT INTO structure_zones (id, site_id, floor_id, name, created_at, updated_at) VALUES ({n}, {n}, {n}, 'Z', 0, 0)"),
        ] {
            exec(&app, &sql).await;
        }
    }
    for (kind, device, zone) in [("hardware", 1, 1), ("hardware", 4, 2), ("ot", 1, 2)] {
        exec(&app, &format!("INSERT INTO structure_device_zones (kind, device_id, zone_id, assigned_at) VALUES ('{kind}', {device}, {zone}, 0)")).await;
    }
    assets::invalidate();
    app
}

async fn user(app: &TestApp, name: &str, role: &str, scope: Option<&str>) -> String {
    sqlx::query("INSERT INTO users (username, password, role, scope, assigned_location) VALUES (?, 'x', ?, ?, ?)")
        .bind(name)
        .bind(role)
        .bind(scope)
        .bind(SITE)
        .execute(&app.pool)
        .await
        .unwrap();
    omnia_backend_rust::sessions::create(&app.pool, name, role, "10.99.0.7").await.unwrap()
}

async fn get(app: &TestApp, token: &str, uri: &str) -> (StatusCode, Value) {
    let request = Request::get(uri).header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    let body = if status == StatusCode::OK { json_body(response).await } else { Value::Null };
    (status, body)
}

fn keys(items: &Value) -> Vec<String> {
    let mut keys: Vec<String> = items.as_array().unwrap().iter().map(|i| i["key"].as_str().unwrap().to_string()).collect();
    keys.sort();
    keys
}

fn item<'a>(body: &'a Value, key: &str) -> &'a Value {
    body["items"].as_array().unwrap().iter().find(|i| i["key"] == key).unwrap_or_else(|| panic!("{key} missing: {body}"))
}

#[tokio::test]
async fn one_list_of_every_kind_with_duplicates_merged() {
    let app = seeded("maint-assets-list").await;
    let admin = user(&app, "admin", "Administrator", None).await;
    let (status, body) = get(&app, &admin, "/api/maintenance/assets?limit=1000").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        keys(&body["items"]),
        [
            "agent:1", "agent:2", "biomed:1", "iot:1", "it:AA:AA:AA:AA:AA:01", "it:AA:AA:AA:AA:AA:02", "it:AA:AA:AA:AA:AA:04", "ot:1", "snmp:2", "snmp:3", "ssh:2",
            "ssh:3", "winrm:1"
        ],
        "decommissioned, retired, revoked and non-IoT records left out: {body}"
    );
    assert_eq!(body["total"], 13);
    let pc = item(&body, "it:AA:AA:AA:AA:AA:01");
    assert_eq!((pc["category"].as_str(), pc["area"].as_str(), pc["online"].as_bool()), (Some("computer"), Some("Ufficio"), Some(true)));
    assert_eq!(pc["also"], serde_json::json!(["iot:2"]), "same MAC");
    let printer = item(&body, "it:AA:AA:AA:AA:AA:02");
    assert_eq!((printer["category"].as_str(), printer["also"].clone()), (Some("printer"), serde_json::json!(["snmp:1"])), "same IP");
    assert_eq!(printer["online"], true, "the SNMP poll answered");
    let server = item(&body, "agent:1");
    assert_eq!((server["category"].as_str(), server["also"].clone()), (Some("computer"), serde_json::json!(["ssh:1"])), "same machine as SSH host and agent");
    let medical = item(&body, "it:AA:AA:AA:AA:AA:04");
    assert_eq!((medical["category"].as_str(), medical["also"].clone()), (Some("medical"), serde_json::json!(["biomed:2"])));
    let laptop = item(&body, "agent:2");
    assert_eq!((laptop["vendor"].as_str(), laptop["model"].as_str(), laptop["online"].as_bool()), (Some("Lenovo"), Some("T14"), Some(true)));
    assert_eq!(item(&body, "snmp:2")["category"], "network");
    assert_eq!(item(&body, "iot:1")["category"], "camera");
    assert_eq!(item(&body, "ot:1")["category"], "ot");
    assert_eq!(item(&body, "ssh:2")["category"], "server");
    assert_eq!(item(&body, "winrm:1")["online"], false);
    assert_eq!(item(&body, "biomed:1")["vendor"], "Draeger");

    // filters and paging
    let (_, by_kind) = get(&app, &admin, "/api/maintenance/assets?kind=ssh").await;
    assert_eq!(keys(&by_kind["items"]), ["agent:1", "ssh:2", "ssh:3"], "a device with a record of the kind");
    let (_, by_category) = get(&app, &admin, "/api/maintenance/assets?category=printer").await;
    assert_eq!(keys(&by_category["items"]), ["it:AA:AA:AA:AA:AA:02", "snmp:3"]);
    let (_, by_q) = get(&app, &admin, "/api/maintenance/assets?q=LENOVO").await;
    assert_eq!(keys(&by_q["items"]), ["agent:2"]);
    let (_, by_key) = get(&app, &admin, "/api/maintenance/assets?key=snmp:1").await;
    assert_eq!(keys(&by_key["items"]), ["it:AA:AA:AA:AA:AA:02"]);
    let (_, unknown) = get(&app, &admin, "/api/maintenance/assets?category=toaster").await;
    assert_eq!(unknown["total"], 0);
    let (_, page) = get(&app, &admin, "/api/maintenance/assets?limit=5&offset=10").await;
    assert_eq!((page["items"].as_array().unwrap().len(), page["total"].as_i64(), page["limit"].as_i64()), (3, Some(13), Some(5)));
}

#[tokio::test]
async fn levels_and_scope() {
    let app = seeded("maint-assets-scope").await;
    let viewer = user(&app, "viewer", "Viewer", None).await;
    for uri in ["/api/maintenance/assets", "/api/maintenance/signals", "/api/maintenance/signals/summary"] {
        assert_eq!(get(&app, &viewer, uri).await.0, StatusCode::FORBIDDEN, "{uri}: Operational and up");
    }
    let local = user(&app, "local", "Worker", Some("Local")).await;
    let (status, body) = get(&app, &local, "/api/maintenance/assets").await;
    assert_eq!(status, StatusCode::OK);
    // PC 1 is placed in the user's site; a manual biomedical product is seen by every site (biomed's
    // own rule); the printer belongs to no site, the monitor and the PLC to the other site
    assert_eq!(keys(&body["items"]), ["biomed:1", "it:AA:AA:AA:AA:AA:01"], "{body}");
    let (_, signals) = get(&app, &local, "/api/maintenance/signals").await;
    assert_eq!(keys(&signals["items"]), ["it:AA:AA:AA:AA:AA:01"]);
    let (_, summary) = get(&app, &local, "/api/maintenance/signals/summary").await;
    assert_eq!((summary["total"].as_i64(), summary["devices"].as_i64()), (Some(1), Some(1)));
    let global = user(&app, "global", "Worker", Some("Global")).await;
    assert_eq!(get(&app, &global, "/api/maintenance/assets").await.1["total"], 13);
}

fn signal<'a>(body: &'a Value, key: &str, code: &str) -> Option<&'a Value> {
    body["items"].as_array().unwrap().iter().find(|s| s["key"] == key && s["code"] == code)
}

#[tokio::test]
async fn every_signal_on_and_off_at_its_threshold() {
    let app = seeded("maint-assets-signals").await;
    let admin = user(&app, "admin", "Administrator", None).await;
    let (status, body) = get(&app, &admin, "/api/maintenance/signals").await;
    assert_eq!(status, StatusCode::OK);
    let pc = "it:AA:AA:AA:AA:AA:01";
    let printer = "it:AA:AA:AA:AA:AA:02";

    let offline = signal(&body, pc, "often_offline").expect("5 in 7 days");
    assert_eq!((offline["severity"].as_str(), offline["params"]["count"].as_i64()), (Some("warning"), Some(5)));
    assert!(signal(&body, printer, "often_offline").is_none(), "4 in 7 days, the fifth older");

    let disk = signal(&body, "agent:2", "disk_full").expect("90 % on the latest sample");
    assert_eq!((disk["severity"].as_str(), disk["params"]["percent"].as_f64()), (Some("warning"), Some(90.0)));
    assert!(signal(&body, "agent:1", "disk_full").is_none(), "89.9 %");

    let updates = signal(&body, "agent:1", "security_updates_pending").expect("the SSH record of the server");
    assert_eq!((updates["params"]["count"].as_i64(), updates["params"]["source"].as_str()), (Some(2), Some("ssh:1")));
    assert!(signal(&body, "agent:2", "security_updates_pending").is_none());

    let kev = signal(&body, "agent:2", "open_vulnerabilities").unwrap();
    assert_eq!((kev["severity"].as_str(), kev["params"]["count"].as_i64(), kev["params"]["kev"].as_i64()), (Some("critical"), Some(1), Some(1)), "one CVE from two sources");
    let maybe = signal(&body, "agent:1", "open_vulnerabilities").unwrap();
    assert_eq!((maybe["severity"].as_str(), maybe["params"]["count"].as_i64(), maybe["params"]["maybe_patched"].as_i64()), (Some("info"), Some(0), Some(1)), "maybe patched is never an alarm");
    assert_eq!(signal(&body, "iot:1", "open_vulnerabilities").unwrap()["severity"], "warning");

    assert!(signal(&body, "agent:1", "agent_silent").is_some_and(|s| s["params"]["source"] == "agent:1"), "601 s");
    assert!(signal(&body, "agent:2", "agent_silent").is_none(), "599 s");
    assert!(signal(&body, "ssh:2", "agent_silent").is_some_and(|s| s["params"]["interval_minutes"] == 360), "721 minutes > 2 x 360");
    assert!(signal(&body, "ssh:3", "agent_silent").is_none(), "719 minutes");

    let supply = signal(&body, printer, "printer_supply_low").expect("10 %");
    assert_eq!((supply["severity"].as_str(), supply["params"]["supply"].as_str()), (Some("warning"), Some("Black Toner")));
    assert_eq!(signal(&body, printer, "printer_error").unwrap()["severity"], "critical");
    assert!(signal(&body, "snmp:3", "printer_supply_low").is_none(), "10.1 %");
    assert!(signal(&body, "snmp:3", "printer_error").is_none(), "only the printer device's status counts");
    assert!(body["items"].as_array().unwrap().iter().all(|s| s["code"] != "disk_smart"), "no SMART source");

    // filters and the summary
    let (_, by_key) = get(&app, &admin, "/api/maintenance/signals?key=ssh:1").await;
    assert!(by_key["items"].as_array().unwrap().iter().all(|s| s["key"] == "agent:1") && by_key["total"].as_i64() == Some(3), "one signal per code: {by_key}");
    let (_, critical) = get(&app, &admin, "/api/maintenance/signals?severity=critical").await;
    assert_eq!(critical["total"], 2);
    let (_, summary) = get(&app, &admin, "/api/maintenance/signals/summary").await;
    assert_eq!(summary["total"], body["total"]);
    assert_eq!(summary["by_code"]["open_vulnerabilities"], serde_json::json!({ "info": 1, "warning": 1, "critical": 1, "total": 3 }));
    assert_eq!(summary["by_code"].as_object().unwrap().len(), signals::SIGNAL_CODES.len());
}

#[tokio::test]
async fn keys_round_trip() {
    for kind in assets::KINDS {
        let id = if kind == assets::Kind::It { "aa-bb-cc-dd-ee-ff" } else { "42" };
        let key = assets::format_key(kind, id);
        assert_eq!(assets::parse_key(&key).map(|(k, id)| assets::format_key(k, &id)), Some(key));
    }
}
