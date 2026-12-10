// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia IoT part B: the fixed rule tables on recorded evidence sets, weak evidence, the policy
//! threats with their 7-day re-arm, botnet behaviour from synthetic flows (threat + a quarantine
//! proposal that is never applied), the vulnerability match of a recognised device and the routes.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::iot::classify::{self, classify, Observation, Weak};
use omnia_backend_rust::iot::{behaviour, db, policy};
use serde_json::{json, Value};
use tower::ServiceExt;

fn obs(items: &[(&str, &str, &str)]) -> Vec<Observation> {
    items.iter().map(|(s, k, v)| Observation::new(s, k, v)).collect()
}

fn none() -> Weak {
    Weak::default()
}

// ---- recorded evidence sets ----

#[test]
fn samsung_fridge_is_a_smart_appliance() {
    let c = classify(
        &obs(&[
            ("ssdp", "server", "SHP, UPnP/1.0, Samsung UPnP SDK/1.0"),
            ("upnp", "manufacturer", "Samsung Electronics"),
            ("upnp", "model_name", "Family Hub Refrigerator"),
            ("upnp", "model_number", "RF23M8590SG"),
            ("upnp", "device_type", "urn:samsung.com:device:RemoteControlReceiver:1"),
            ("upnp", "friendly_name", "[Refrigerator] Samsung"),
        ]),
        &none(),
    );
    assert_eq!((c.category, c.vendor.as_str(), c.is_iot), ("smart_appliance", "Samsung", true));
    assert_eq!(c.model, "Family Hub Refrigerator RF23M8590SG");
    assert!(c.confidence >= 60, "{}", c.confidence);
    assert!(c.evidence.iter().any(|u| u.rule == "name_appliance"));
}

#[test]
fn hikvision_camera_with_firmware() {
    let c = classify(
        &obs(&[
            ("upnp", "manufacturer", "Hikvision"),
            ("upnp", "model_name", "DS-2CD2032-I"),
            ("upnp", "firmware", "V5.4.5 build 170124"),
            ("http", "server", "App-webs/"),
            ("ports", "port.554", "open"),
            ("ports", "port.80", "open"),
        ]),
        &none(),
    );
    assert_eq!((c.category, c.vendor.as_str(), c.model.as_str(), c.firmware.as_str()), ("camera", "Hikvision", "DS-2CD2032-I", "V5.4.5 build 170124"));
    assert!(c.confidence >= 80, "{}", c.confidence);
}

#[test]
fn samsung_tv_answering_dial() {
    let c = classify(
        &obs(&[
            ("upnp", "device_type", "urn:dial-multiscreen-org:device:dial:1"),
            ("upnp", "manufacturer", "Samsung Electronics"),
            ("upnp", "model_name", "UE55RU7400"),
            ("upnp", "friendly_name", "[TV] Samsung 7 Series (55)"),
            ("mdns", "service", "_airplay._tcp"),
        ]),
        &none(),
    );
    assert_eq!((c.category, c.vendor.as_str()), ("tv_media", "Samsung"));
    assert!(c.confidence >= 50, "{}", c.confidence);
}

#[test]
fn shelly_plug() {
    let c = classify(
        &obs(&[
            ("mdns", "service", "_shelly._tcp, _http._tcp"),
            ("mdns", "instance", "shellyplug-s-7C87CE"),
            ("mdns", "model", "SHPLG-S"),
            ("mdns", "fv", "20230913-112003/v1.14.0-gcb84623"),
            ("http", "title", "Shelly Plug S"),
        ]),
        &none(),
    );
    assert_eq!((c.category, c.vendor.as_str(), c.model.as_str()), ("smart_plug_light", "Shelly", "SHPLG-S"));
    assert!(c.confidence >= 70, "{}", c.confidence);
}

#[test]
fn hp_printer() {
    let c = classify(
        &obs(&[
            ("mdns", "service", "_ipp._tcp, _printer._tcp, _pdl-datastream._tcp"),
            ("mdns", "ty", "HP LaserJet Pro M404dn"),
            ("http", "server", "HP HTTP Server; HP LaserJet Pro M404dn - W1A53A"),
            ("ports", "port.9100", "open"),
        ]),
        &none(),
    );
    assert_eq!((c.category, c.vendor.as_str(), c.model.as_str(), c.is_iot), ("printer", "HP", "HP LaserJet Pro M404dn", false));
    assert!(c.confidence >= 80, "{}", c.confidence);
}

#[test]
fn fritzbox_router_is_not_iot() {
    let c = classify(
        &obs(&[
            ("ssdp", "server", "FRITZ!Box 7590 UPnP/1.0 AVM FRITZ!Box 7590 154.07.57"),
            ("upnp", "device_type", "urn:schemas-upnp-org:device:InternetGatewayDevice:2"),
            ("upnp", "manufacturer", "AVM Berlin"),
            ("upnp", "model_name", "FRITZ!Box 7590"),
            ("ports", "port.49152", "open"),
        ]),
        &none(),
    );
    assert_eq!((c.category, c.vendor.as_str(), c.is_iot), ("router_ap", "AVM", false));
}

#[test]
fn isp_gateway_with_a_usp_agent_is_a_router() {
    // recorded on a real home LAN (2026-11-09): only mDNS of the TR-369 agent and port 80
    let c = classify(
        &obs(&[("mdns", "service", "_usp-agt-mqtt._tcp"), ("mdns", "instance", "_SFZgtpDko95usJl5"), ("ports", "port.80", "open")]),
        &none(),
    );
    assert_eq!((c.category, c.is_iot), ("router_ap", false));
}

#[test]
fn a_mac_is_a_computer() {
    let c = classify(
        &obs(&[("mdns", "service", "_smb._tcp, _afpovertcp._tcp, _ssh._tcp"), ("mdns", "model", "MacBookPro18,3"), ("mdns", "instance", "Anna's MacBook Pro")]),
        &none(),
    );
    assert_eq!((c.category, c.vendor.as_str(), c.is_iot), ("computer", "Apple", false));
}

#[test]
fn a_bare_web_server_stays_unknown() {
    let c = classify(&obs(&[("ports", "port.80", "open"), ("http", "server", "nginx"), ("http", "title", "Welcome")]), &none());
    assert_eq!((c.category, c.vendor.as_str(), c.is_iot), ("unknown", "", false));
    assert!(c.confidence < 20, "{}", c.confidence);
}

#[test]
fn weak_evidence_alone_stays_low() {
    let weak = Weak { oui_vendor: "Hangzhou Hikvision Digital Technology Co.,Ltd.".into(), hostname: "ipcam-hikvision-ingresso".into() };
    let c = classify(&obs(&[("ports", "port.80", "open")]), &weak);
    assert_eq!((c.category, c.vendor.as_str()), ("camera", "Hikvision"));
    assert!(c.confidence <= 25, "weak evidence is capped: {}", c.confidence);
    // a phone vendor's OUI never makes a category by itself
    let c = classify(&[], &Weak { oui_vendor: "Samsung Electronics Co.,Ltd".into(), hostname: String::new() });
    assert_eq!(c.category, "unknown");
}

#[test]
fn hostile_text_is_only_matched_never_trusted() {
    let c = classify(&obs(&[("upnp", "manufacturer", "<script>alert(1)</script>\u{202E}"), ("upnp", "model_name", &"A".repeat(5000))]), &none());
    assert!(c.vendor.chars().count() <= 64 && !c.vendor.contains('\u{202E}'));
    assert!(c.model.chars().count() <= 64);
}

// ---- database: classification, policy, behaviour ----

const CAMERA: &str = "AA:BB:CC:00:00:01";
const ROUTER: &str = "AA:BB:CC:00:00:02";

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    app
}

async fn observe(app: &TestApp, mac: &str, ip: &str, items: &[(&str, &str, &str)]) {
    for (s, k, v) in items {
        assert!(db::record_observation(&app.pool, mac, ip, s, k, v).await.unwrap(), "{s}.{k}");
    }
}

async fn camera(app: &TestApp, ip: &str, extra_ports: &[&str]) {
    observe(app, CAMERA, ip, &[("upnp", "manufacturer", "Hikvision"), ("upnp", "model_name", "DS-2CD2032-I"), ("upnp", "firmware", "V5.4.5 build 170124"), ("ports", "port.554", "open")]).await;
    for port in extra_ports {
        observe(app, CAMERA, ip, &[("ports", port, "open")]).await;
    }
}

async fn threats(app: &TestApp, kind: &str) -> Vec<(i64, String, String)> {
    sqlx::query_as("SELECT id, severity, status FROM Network_Threats WHERE threat_type = ? ORDER BY id").bind(kind).fetch_all(&app.pool).await.unwrap()
}

#[tokio::test]
async fn classification_is_stored_once_and_never_touches_the_inventory() {
    let app = app("iot-store").await;
    sqlx::query("INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address) VALUES ('Cam ingresso', 'PC Industriale', 'IT', 'AA:BB:CC:00:00:01', '10.20.0.5')")
        .execute(&app.pool)
        .await
        .unwrap();
    camera(&app, "10.20.0.5", &[]).await;
    assert_eq!(classify::classify_all(&app.pool).await.unwrap(), 1);
    assert_eq!(classify::classify_all(&app.pool).await.unwrap(), 0, "nothing changed");
    let (category, vendor, asset_id, evidence): (String, String, Option<i64>, String) =
        sqlx::query_as("SELECT category, vendor, asset_id, evidence_json FROM iot_devices WHERE mac = ?").bind(CAMERA).fetch_one(&app.pool).await.unwrap();
    assert_eq!((category.as_str(), vendor.as_str()), ("camera", "Hikvision"));
    assert!(asset_id.is_some());
    assert!(serde_json::from_str::<Vec<Value>>(&evidence).unwrap().len() >= 3);
    let kind: String = sqlx::query_scalar("SELECT Tipo_Dispositivo FROM Asset_Hardware WHERE MAC_Address = 'AA:BB:CC:00:00:01'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(kind, "PC Industriale", "a registered device keeps the type a person set");
}

#[tokio::test]
async fn an_open_triage_proposal_gets_the_category_as_a_suggestion() {
    let app = app("iot-triage").await;
    let entry = omnia_backend_rust::automation_log::NewEntry {
        activity: "new_device_triage".into(),
        action: "register_device".into(),
        target: ROUTER.to_uppercase(),
        level: "suggest".into(),
        status: "proposed".into(),
        reason: "risk_unknown".into(),
        actor: "omnia".into(),
        details: json!({ "mac": ROUTER.to_uppercase(), "ip": "10.20.0.1", "suggested_type": null }),
        undo: None,
    };
    let id = omnia_backend_rust::automation_log::record(&app.ctx, entry).await.unwrap();
    observe(&app, ROUTER, "10.20.0.1", &[("upnp", "device_type", "urn:schemas-upnp-org:device:InternetGatewayDevice:2"), ("upnp", "manufacturer", "AVM Berlin")]).await;
    classify::classify_all(&app.pool).await.unwrap();
    let details: String = sqlx::query_scalar("SELECT details_json FROM automation_log WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    let details: Value = serde_json::from_str(&details).unwrap();
    assert_eq!(details["iot_category"], "router_ap");
    assert_eq!(details["suggested_type"], "Access Point");
    assert_eq!(details["mac"], ROUTER.to_uppercase(), "the rest is untouched");
}

#[tokio::test]
async fn exposed_service_fires_once_and_rearms_after_seven_days() {
    let app = app("iot-exposed").await;
    camera(&app, "10.20.0.5", &["port.23"]).await;
    classify::classify_all(&app.pool).await.unwrap();
    assert_eq!(policy::check_all(&app.ctx).await.unwrap(), 1);
    let first = threats(&app, policy::EXPOSED_SERVICE).await;
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].1, "MEDIUM");
    let msg: String = sqlx::query_scalar("SELECT details_msg FROM Network_Threats WHERE id = ?").bind(first[0].0).fetch_one(&app.pool).await.unwrap();
    let msg: Value = serde_json::from_str(&msg).unwrap();
    assert_eq!(msg["code"], "iot.threat.exposed_service");
    assert_eq!((msg["params"]["device"].as_str(), msg["params"]["ports"].as_str()), (Some("Hikvision DS-2CD2032-I"), Some("23")));

    // within 7 days: nothing more, even once the user resolved it
    assert_eq!(policy::check_all(&app.ctx).await.unwrap(), 0);
    sqlx::query("UPDATE Network_Threats SET status = 'resolved', updated_at = datetime('now', '-3 days')").execute(&app.pool).await.unwrap();
    assert_eq!(policy::check_all(&app.ctx).await.unwrap(), 0);
    assert_eq!(threats(&app, policy::EXPOSED_SERVICE).await.len(), 1);

    // after 7 days the condition still there is reported again
    sqlx::query("UPDATE Network_Threats SET updated_at = datetime('now', '-8 days'), created_at = datetime('now', '-8 days')").execute(&app.pool).await.unwrap();
    assert_eq!(policy::check_all(&app.ctx).await.unwrap(), 1);
    let after = threats(&app, policy::EXPOSED_SERVICE).await;
    assert_eq!(after.len(), 2);
    assert_eq!(after[1].2, "active");
}

#[tokio::test]
async fn upnp_alone_spares_routers_and_safe_listed_devices_never_alert() {
    let app = app("iot-upnp").await;
    observe(&app, ROUTER, "10.20.0.1", &[("upnp", "device_type", "urn:schemas-upnp-org:device:InternetGatewayDevice:2"), ("ports", "port.49152", "open"), ("ports", "port.23", "open")]).await;
    camera(&app, "10.20.0.5", &["port.49152"]).await;
    sqlx::query("INSERT INTO Network_Exceptions (MAC_Address, IP_Address, Hostname, Motivo) VALUES ('AA:BB:CC:00:00:01', '10.20.0.5', 'cam', 'test')").execute(&app.pool).await.unwrap();
    classify::classify_all(&app.pool).await.unwrap();
    assert_eq!(policy::check_all(&app.ctx).await.unwrap(), 0);
    assert!(threats(&app, policy::EXPOSED_SERVICE).await.is_empty());
}

#[tokio::test]
async fn iot_outside_the_iot_subnets_is_reported_low() {
    let app = app("iot-office").await;
    camera(&app, "192.168.1.20", &[]).await;
    classify::classify_all(&app.pool).await.unwrap();
    // no subnets set: the rule is off
    assert_eq!(policy::check_all(&app.ctx).await.unwrap(), 0);
    omnia_backend_rust::snmp::store::set_setting(&app.pool, policy::SUBNETS_KEY, r#"["192.168.50.0/24"]"#).await.unwrap();
    assert_eq!(policy::check_all(&app.ctx).await.unwrap(), 1);
    let found = threats(&app, policy::IN_OFFICE_NETWORK).await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].1, "LOW");
    let msg: String = sqlx::query_scalar("SELECT details_msg FROM Network_Threats WHERE id = ?").bind(found[0].0).fetch_one(&app.pool).await.unwrap();
    let msg: Value = serde_json::from_str(&msg).unwrap();
    assert_eq!((msg["code"].as_str(), msg["params"]["subnet"].as_str()), (Some("iot.threat.in_office_network"), Some("192.168.1.0/24")));
    // inside an IoT subnet: nothing
    let app2 = self::app("iot-office-in").await;
    camera(&app2, "192.168.50.9", &[]).await;
    classify::classify_all(&app2.pool).await.unwrap();
    omnia_backend_rust::snmp::store::set_setting(&app2.pool, policy::SUBNETS_KEY, r#"["192.168.50.0/24"]"#).await.unwrap();
    assert_eq!(policy::check_all(&app2.ctx).await.unwrap(), 0);
}

async fn set_level(app: &TestApp, activity: &str, level: &str) {
    omnia_backend_rust::automation::level(&app.ctx, activity).await;
    sqlx::query("INSERT OR REPLACE INTO automation_policies (activity, level, updated_at, updated_by) VALUES (?, ?, '', 'test')")
        .bind(activity)
        .bind(level)
        .execute(&app.pool)
        .await
        .unwrap();
}

async fn synthetic_flows(app: &TestApp, src: &str, now: i64, public: usize, internal: usize) {
    omnia_backend_rust::flow_collector::store::ensure_table(&app.pool).await.unwrap();
    let hour = now - now.rem_euclid(3600);
    let mut dsts: Vec<String> = (0..public).map(|i| format!("203.0.{}.{}", i / 200, i % 200 + 1)).collect();
    dsts.extend((0..internal).map(|i| format!("10.20.1.{}", i + 1)));
    for dst in dsts {
        sqlx::query("INSERT OR IGNORE INTO flow_pairs_hour (hour_ts, src, dst, bytes, packets, flows) VALUES (?, ?, ?, 600, 4, 1)").bind(hour).bind(src).bind(dst).execute(&app.pool).await.unwrap();
    }
}

#[tokio::test]
async fn botnet_behaviour_raises_a_threat_and_only_proposes_quarantine() {
    let app = app("iot-botnet").await;
    camera(&app, "10.20.0.5", &[]).await;
    classify::classify_all(&app.pool).await.unwrap();
    let now = omnia_backend_rust::util_time::now_secs() as i64;

    // under the limits: nothing
    synthetic_flows(&app, "10.20.0.5", now, 50, 10).await;
    assert_eq!(behaviour::check_all(&app.ctx, now).await.unwrap(), 0);

    // 80 public peers in one hour, with the Autopilot level at `confirm`
    set_level(&app, "device_quarantine", "confirm").await;
    synthetic_flows(&app, "10.20.0.5", now, 80, 0).await;
    assert_eq!(behaviour::check_all(&app.ctx, now).await.unwrap(), 1);
    let found = threats(&app, behaviour::THREAT_TYPE).await;
    assert_eq!((found.len(), found[0].1.as_str()), (1, "HIGH"));
    let msg: String = sqlx::query_scalar("SELECT details_msg FROM Network_Threats WHERE id = ?").bind(found[0].0).fetch_one(&app.pool).await.unwrap();
    let msg: Value = serde_json::from_str(&msg).unwrap();
    assert_eq!(msg["code"], "iot.threat.botnet_behaviour");
    assert_eq!(msg["params"]["detail"]["code"], "iot.behaviour.external_peers");
    assert_eq!(msg["params"]["detail"]["params"]["count"], 80);

    let entries: Vec<(String, String, String, String)> =
        sqlx::query_as("SELECT activity, action, status, details_json FROM automation_log WHERE activity = 'device_quarantine'").fetch_all(&app.pool).await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!((entries[0].0.as_str(), entries[0].1.as_str(), entries[0].2.as_str()), ("device_quarantine", "quarantine_device", "awaiting_confirmation"));
    let details: Value = serde_json::from_str(&entries[0].3).unwrap();
    assert_eq!((details["threat_id"].as_i64(), details["ip"].as_str()), (Some(found[0].0), Some("10.20.0.5")));
    let quarantined: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM Quarantined_Devices").fetch_one(&app.pool).await.unwrap();
    assert_eq!(quarantined, 0, "never applied: a person confirms");

    // the next pass within 7 days adds neither a threat nor a proposal
    assert_eq!(behaviour::check_all(&app.ctx, now).await.unwrap(), 0);
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM automation_log WHERE activity = 'device_quarantine'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn botnet_scanning_with_the_autopilot_off_writes_no_proposal() {
    let app = app("iot-botnet-off").await;
    camera(&app, "10.20.0.5", &[]).await;
    classify::classify_all(&app.pool).await.unwrap();
    let now = omnia_backend_rust::util_time::now_secs() as i64;
    // `auto` is above the activity's maximum: it counts as the default (`off`)
    set_level(&app, "device_quarantine", "auto").await;
    synthetic_flows(&app, "10.20.0.5", now, 0, 15).await;
    assert_eq!(behaviour::check_all(&app.ctx, now).await.unwrap(), 1);
    let msg: String = sqlx::query_scalar("SELECT details_msg FROM Network_Threats WHERE threat_type = ?").bind(behaviour::THREAT_TYPE).fetch_one(&app.pool).await.unwrap();
    assert!(msg.contains("iot.behaviour.internal_hosts"), "{msg}");
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM automation_log WHERE activity = 'device_quarantine'").fetch_one(&app.pool).await.unwrap_or(0);
    assert_eq!(n, 0);
}

#[tokio::test]
async fn a_port_scan_from_the_device_counts_as_scanning() {
    let app = app("iot-portscan").await;
    camera(&app, "10.20.0.5", &[]).await;
    classify::classify_all(&app.pool).await.unwrap();
    app.ctx.threats.ensure_msg_column().await.unwrap();
    let scan = json!({"code": "port_scan.registered_device", "params": {"ip": "10.20.0.5", "ports": {"code": "port_scan.ports_more", "params": {"ports": "1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12", "more": 3}}}});
    sqlx::query("INSERT INTO Network_Threats (threat_type, source_ip, severity, details, details_msg) VALUES ('REGISTERED_DEVICE_SCAN', '10.20.0.5', 'MEDIUM', 'x', ?)")
        .bind(scan.to_string())
        .execute(&app.pool)
        .await
        .unwrap();
    let now = omnia_backend_rust::util_time::now_secs() as i64;
    let s = behaviour::signals(&app.ctx, "10.20.0.5", now).await.unwrap();
    assert_eq!(s.scanned_ports, 15);
    assert_eq!(behaviour::check_all(&app.ctx, now).await.unwrap(), 1);
}

// ---- vulnerability match ----

async fn small_local_list(app: &TestApp) {
    omnia_backend_rust::vuln::store::ensure_tables(&app.pool).await.unwrap();
    for (id, severity) in [("CVE-2017-7921", "CRITICAL"), ("CVE-2021-36260", "CRITICAL"), ("CVE-2099-0001", "HIGH")] {
        sqlx::query("INSERT INTO vuln_cves (id, severity, cvss, summary, source) VALUES (?, ?, 9.8, 'test', 'nvd')").bind(id).bind(severity).execute(&app.pool).await.unwrap();
    }
    let rows = [
        // firmware below 5.4.5 only: the camera runs 5.4.5, not affected
        ("CVE-2017-7921", "o", "ds-2cd2032-i_firmware", "", "5.4.5"),
        // firmware below 5.5.0: affected
        ("CVE-2021-36260", "o", "ds-2cd2032-i_firmware", "", "5.5.0"),
        // the bridge hardware, every version
        ("CVE-2099-0001", "h", "bsb002", "", ""),
    ];
    for (cve, part, product, exact, end_excl) in rows {
        let vendor = if part == "h" { "signify" } else { "hikvision" };
        sqlx::query("INSERT INTO vuln_affected (cve_id, source, part, vendor, product, exact, end_excl) VALUES (?, 'nvd', ?, ?, ?, ?, ?)")
            .bind(cve)
            .bind(part)
            .bind(vendor)
            .bind(product)
            .bind(exact)
            .bind(end_excl)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    sqlx::query("INSERT INTO vuln_kev (cve_id) VALUES ('CVE-2021-36260')").execute(&app.pool).await.unwrap();
}

#[tokio::test]
async fn recognised_devices_get_findings_from_the_local_lists() {
    let app = app("iot-vuln").await;
    camera(&app, "10.20.0.5", &[]).await;
    observe(&app, "AA:BB:CC:00:00:03", "10.20.0.7", &[("upnp", "manufacturer", "Signify"), ("upnp", "model_name", "Philips hue bridge 2015"), ("upnp", "model_number", "BSB002")]).await;
    classify::classify_all(&app.pool).await.unwrap();
    small_local_list(&app).await;
    let caps = omnia_backend_rust::vuln::Caps::new(false);
    assert_eq!(omnia_backend_rust::vuln::matcher::check_iot_devices(&app.pool, &caps).await.unwrap(), 2);
    let findings: Vec<(String, String, String, bool, String)> =
        sqlx::query_as("SELECT f.cve_id, a.name, f.version, f.kev, f.fixed FROM vuln_findings f JOIN vuln_assets a ON a.asset_kind = f.asset_kind AND a.asset_id = f.asset_id WHERE f.asset_kind = 'iot' ORDER BY f.cve_id")
            .fetch_all(&app.pool)
            .await
            .unwrap();
    assert_eq!(findings.len(), 2, "{findings:?}");
    assert_eq!((findings[0].0.as_str(), findings[0].1.as_str(), findings[0].2.as_str(), findings[0].3, findings[0].4.as_str()), ("CVE-2021-36260", "Hikvision DS-2CD2032-I", "5.4.5", true, "5.5.0"));
    assert_eq!((findings[1].0.as_str(), findings[1].2.as_str()), ("CVE-2099-0001", ""), "hardware only: no version");

    // the device detail: confirmed (version matched) and probable (product only)
    let (status, body) = call(&app, "Viewer", "GET", "/api/iot/devices/AA:BB:CC:00:00:01", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["findings"][0]["level"], "confirmed");
    assert_eq!(body["findings"][0]["fixed_version"], "5.5.0");
    assert_eq!(body["device"]["vulns"]["kev"], 1);
    assert_eq!(body["device"]["vulns"]["max_severity"], "CRITICAL");
    let (_, bridge) = call(&app, "Viewer", "GET", "/api/iot/devices/aa-bb-cc-00-00-03", None).await;
    assert_eq!(bridge["findings"][0]["level"], "probable");

    // the vulnerability view's detail accepts the `iot` kind
    let id: i64 = sqlx::query_scalar("SELECT rowid FROM iot_devices WHERE mac = ?").bind(CAMERA).fetch_one(&app.pool).await.unwrap();
    let (status, _) = call(&app, "Viewer", "GET", &format!("/api/vuln/assets/iot/{id}"), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the vulnerability view is Admin only");
    let (status, detail) = call(&app, "IT Manager", "GET", &format!("/api/vuln/assets/iot/{id}"), None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["findings"].as_array().unwrap().len(), 1);

    // a device no longer recognised leaves no results behind
    sqlx::query("DELETE FROM iot_devices WHERE mac = ?").bind(CAMERA).execute(&app.pool).await.unwrap();
    omnia_backend_rust::vuln::matcher::check_iot_devices(&app.pool, &caps).await.unwrap();
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vuln_findings WHERE asset_kind = 'iot' AND asset_id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(left, 0);
}

// ---- routes ----

async fn call(app: &TestApp, role: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, &format!("user-{role}"), role).await;
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

#[tokio::test]
async fn device_list_shape_before_and_after_the_first_probe() {
    let app = app("iot-routes").await;
    let (status, empty) = call(&app, "Viewer", "GET", "/api/iot/devices", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(empty, json!({ "devices": [], "probes_enabled": true, "last_probe_at": null }));
    camera(&app, "10.20.0.5", &["port.23", "port.8883"]).await;
    classify::classify_all(&app.pool).await.unwrap();
    let (_, list) = call(&app, "Viewer", "GET", "/api/iot/devices", None).await;
    let d = &list["devices"][0];
    for key in ["mac", "ip", "category", "vendor", "model", "firmware", "confidence", "is_iot", "first_seen", "last_classified", "asset_id", "exposure", "vulns"] {
        assert!(d.get(key).is_some(), "{key}");
    }
    assert_eq!(d["exposure"], json!(["telnet", "rtsp", "mqtts"]));
    assert_eq!(d["vulns"], json!({ "total": 0, "kev": 0, "critical": 0, "high": 0, "max_severity": null }));
    assert!(list["last_probe_at"].is_string());
    let (_, detail) = call(&app, "Viewer", "GET", "/api/iot/devices/AA:BB:CC:00:00:01", None).await;
    assert_eq!(detail["evidence"].as_array().unwrap().len(), 6);
    assert_eq!(detail["advice"], json!([]));
    assert_eq!(call(&app, "Viewer", "GET", "/api/iot/devices/not-a-mac", None).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call(&app, "Viewer", "GET", "/api/iot/devices/AA:BB:CC:00:00:09", None).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn settings_and_probe_are_admin_only_and_validated() {
    let app = app("iot-settings").await;
    assert_eq!(call(&app, "Viewer", "GET", "/api/iot/settings", None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, "Manager", "PUT", "/api/iot/settings", Some(json!({ "iot_probes": false }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, "Manager", "POST", "/api/iot/probe", None).await.0, StatusCode::FORBIDDEN);
    let (status, body) = call(&app, "Administrator", "GET", "/api/iot/settings", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((body["iot_probes"].as_bool(), body["iot_subnets"].clone()), (Some(true), json!([])));
    let (status, bad) = call(&app, "Administrator", "PUT", "/api/iot/settings", Some(json!({ "iot_subnets": ["192.168.50.0/24", "999.1.1.0/24"] }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!((bad["detail"].as_str(), bad["msg"]["code"].as_str(), bad["msg"]["params"]["value"].as_str()), (Some("invalid_subnet"), Some("iot.settings.invalid_subnet"), Some("999.1.1.0/24")));
    let (status, body) = call(&app, "Administrator", "PUT", "/api/iot/settings", Some(json!({ "iot_probes": false, "iot_subnets": ["192.168.50.3/24"] }))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((body["iot_probes"].as_bool(), body["iot_subnets"].clone()), (Some(false), json!(["192.168.50.0/24"])));
    // probes switched off: probe now is refused
    let (status, body) = call(&app, "Administrator", "POST", "/api/iot/probe", None).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("probes_disabled")));
    call(&app, "Administrator", "PUT", "/api/iot/settings", Some(json!({ "iot_probes": true }))).await;
    let (status, body) = call(&app, "Administrator", "POST", "/api/iot/probe", None).await;
    assert_eq!((status, body), (StatusCode::ACCEPTED, json!({ "started": true })));
}
