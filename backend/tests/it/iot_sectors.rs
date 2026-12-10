// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Industrial, logistics and office devices in the IoT classifier (session 19e, part B): the fixed
//! rules on synthetic evidence, per vendor family and sector, the negative cases, the kind (the
//! sector catalogue key), the fingerprint of the device form (no port opened, no invented
//! percentage) and the OT inventory proposal (never created by itself).

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{session_with_user, TestApp, LAN_CLIENT};
use omnia_backend_rust::iot::classify::{self, classify, Classification, Observation, Weak};
use omnia_backend_rust::iot::kinds;
use omnia_backend_rust::iot::rules::WEAK_CAP;
use serde_json::{json, Value};
use tower::ServiceExt;

fn obs(items: &[(&str, &str, &str)]) -> Vec<Observation> {
    items.iter().map(|(s, k, v)| Observation::new(s, k, v)).collect()
}

fn weak(oui_vendor: &str, hostname: &str) -> Weak {
    Weak { oui_vendor: oui_vendor.into(), hostname: hostname.into() }
}

fn kind(c: &Classification) -> Option<&'static str> {
    kinds::kind(c.category, &c.vendor, &c.model, &serde_json::to_string(&c.evidence).unwrap())
}

// ---- the rules ----

/// The OUI vendor string of each maker of industrial automation only, and the vendor Omnia shows.
const INDUSTRIAL_MAKERS: &[(&str, &str)] = &[
    ("Siemens AG", "Siemens"),
    ("Rockwell Automation", "Rockwell Automation"),
    ("Allen-Bradley Company, Inc.", "Rockwell Automation"),
    ("Schneider Electric", "Schneider Electric"),
    ("ABB Automation Products", "ABB"),
    ("OMRON Corporation", "Omron"),
    ("Beckhoff Automation GmbH", "Beckhoff"),
    ("Phoenix Contact GmbH & Co. KG", "Phoenix Contact"),
    ("WAGO Kontakttechnik GmbH", "WAGO"),
    ("B&R Industrial Automation GmbH", "B&R"),
    ("Pilz GmbH & Co. KG", "Pilz"),
    ("SICK AG", "SICK"),
    ("Festo AG & Co. KG", "Festo"),
    ("Bosch Rexroth AG", "Bosch Rexroth"),
    ("Lenze SE", "Lenze"),
    ("SEW-EURODRIVE GmbH & Co KG", "SEW-Eurodrive"),
    ("KUKA Roboter GmbH", "KUKA"),
    ("FANUC Corporation", "FANUC"),
    ("YASKAWA Electric Corporation", "Yaskawa"),
    ("Hirschmann Automation and Control GmbH", "Hirschmann"),
    ("Belden Inc.", "Hirschmann"),
    ("HMS Industrial Networks AB", "HMS Networks"),
    ("Weidmüller Interface GmbH", "Weidmüller"),
    ("Hans Turck GmbH & Co. KG", "Turck"),
    ("ifm electronic gmbh", "ifm"),
    ("KEYENCE CORPORATION", "Keyence"),
    ("Cognex Corporation", "Cognex"),
    ("CIRCUTOR, SA", "Circutor"),
    ("Fagor Automation S. Coop.", "Fagor Automation"),
    ("Yokogawa Electric Corporation", "Yokogawa"),
];

#[test]
fn every_industrial_maker_is_recognised_from_its_oui_with_low_confidence() {
    for (oui, vendor) in INDUSTRIAL_MAKERS {
        let c = classify(&[], &weak(oui, ""));
        assert_eq!((c.category, c.vendor.as_str(), c.is_iot), ("industrial", *vendor, false), "{oui}");
        assert!((10..=WEAK_CAP).contains(&c.confidence), "{oui}: {}", c.confidence);
    }
}

#[test]
fn makers_of_other_things_are_named_without_a_category() {
    // Mitsubishi Electric air conditioners, Legrand sockets, Honeywell thermostats, Advantech PCs, Cisco, Logitech
    for (oui, vendor) in [
        ("Mitsubishi Electric Corporation", "Mitsubishi Electric"),
        ("Legrand", "Legrand"),
        ("Honeywell International", "Honeywell"),
        ("Advantech Co., Ltd.", "Advantech"),
        ("Cisco Systems, Inc", "Cisco"),
        ("Logitech", "Logitech"),
    ] {
        let c = classify(&[], &weak(oui, ""));
        assert_eq!((c.category, c.vendor.as_str()), ("unknown", vendor), "{oui}");
    }
}

#[test]
fn what_an_industrial_device_says_about_itself_gives_category_and_kind() {
    let cases: &[(&[(&str, &str, &str)], &str, Option<&str>)] = &[
        (&[("http", "title", "SIMATIC S7-1500 CPU 1516-3 PN/DP"), ("tls", "subject_o", "Siemens AG")], "Siemens", Some("plc")),
        (&[("snmp", "sys_descr", "Siemens, SIMATIC NET, SCALANCE X208, 6GK5 208-0BA10-2AA3, HW: 7, FW: V5.2.3")], "Siemens", Some("industrial_switch")),
        (&[("http", "title", "SINAMICS G120 Web Server")], "", Some("drive")),
        (&[("http", "title", "Allen-Bradley 1756-L83E ControlLogix")], "Rockwell Automation", Some("plc")),
        (&[("http", "title", "PanelView Plus 7")], "", Some("hmi_panel")),
        (&[("http", "server", "Schneider-WEB"), ("http", "title", "Modicon M580")], "Schneider Electric", Some("plc")),
        (&[("http", "title", "Altivar Process ATV630")], "", Some("drive")),
        (&[("http", "title", "WAGO PFC200 Web-Based Management")], "WAGO", Some("plc")),
        (&[("upnp", "manufacturer", "Phoenix Contact"), ("upnp", "model_name", "AXC F 2152 PLCnext")], "Phoenix Contact", Some("plc")),
        (&[("http", "title", "mGuard Web Interface"), ("tls", "subject_o", "Phoenix Contact Cyber Security")], "Phoenix Contact", Some("industrial_firewall")),
        (&[("http", "title", "Beckhoff TwinCAT Device Manager")], "Beckhoff", Some("plc")),
        (&[("http", "title", "KUKA KR C4 Smartpad")], "KUKA", Some("industrial_robot")),
        (&[("http", "title", "SINUMERIK 840D sl Operate")], "", Some("cnc_controller")),
        (&[("http", "title", "Cognex In-Sight 7802")], "Cognex", Some("vision_system")),
        (&[("http", "title", "Cognex DataMan 370")], "Cognex", Some("fixed_code_reader")),
        (&[("http", "title", "Moxa MGate MB3170")], "Moxa", Some("industrial_gateway")),
        (&[("http", "title", "Moxa EDS-408A Managed Switch")], "Moxa", Some("industrial_switch")),
        (&[("http", "title", "eWON Flexy 205")], "HMS Networks", Some("remote_access_router")),
        (&[("http", "title", "SENTRON PAC4200")], "", Some("energy_meter")),
        (&[("http", "title", "Pilz PNOZ m B1"), ("tls", "subject_o", "Pilz GmbH & Co. KG")], "Pilz", Some("safety_plc")),
        (&[("http", "title", "Automate programmable Modicon M221")], "Schneider Electric", Some("plc")),
    ];
    for (items, vendor, expected) in cases {
        let c = classify(&obs(items), &Weak::default());
        assert_eq!((c.category, c.is_iot), ("industrial", false), "{items:?}");
        if !vendor.is_empty() {
            assert_eq!(c.vendor, *vendor, "{items:?}");
        }
        assert!(c.confidence > WEAK_CAP, "{items:?}: {}", c.confidence);
        assert_eq!(kind(&c), *expected, "{items:?}");
        assert_eq!(kinds::sector(c.category, kind(&c)), Some("manufacturing"), "{items:?}");
    }
}

#[test]
fn a_siemens_oui_and_a_factory_hostname_stay_weak() {
    let c = classify(&[], &weak("Siemens AG", "PLC-LINEA3"));
    assert_eq!(c.category, "industrial");
    assert!(c.confidence <= WEAK_CAP);
    assert!(c.evidence.iter().any(|used| used.rule == "hostname_industrial"));
    // a factory hostname alone is never enough
    for name in ["PLC-LINEA3", "HMI_PRESSA2", "SPS-01", "simatic-s7-1500", "scada-srv"] {
        let c = classify(&[], &weak("", name));
        assert_eq!(c.category, "unknown", "{name}");
        assert_eq!(classify(&[], &weak("Dell Inc.", name)).category, "unknown", "{name}");
    }
}

#[test]
fn logistics_devices_are_recognised() {
    let cases: &[(&[(&str, &str, &str)], Weak, &str, Option<&str>)] = &[
        (&[("upnp", "manufacturer", "Zebra Technologies"), ("upnp", "model_name", "TC52")], Weak::default(), "logistics", Some("handheld_terminal")),
        (&[("http", "title", "Zebra ZT410 Print Server"), ("mdns", "service", "_pdl-datastream._tcp")], Weak::default(), "printer", Some("label_printer")),
        (&[("http", "title", "Honeywell PM45 Label Printer")], Weak::default(), "printer", Some("label_printer")),
        (&[("mdns", "service", "_ipp._tcp"), ("mdns", "ty", "SATO CL4NX Plus")], weak("SATO Corporation", ""), "printer", Some("label_printer")),
        (&[("http", "title", "Bixolon SPP-R310")], Weak::default(), "printer", Some("mobile_printer")),
        (&[("http", "title", "Datalogic Memor 11")], Weak::default(), "logistics", Some("handheld_terminal")),
        (&[("http", "title", "Impinj Speedway R420")], Weak::default(), "logistics", Some("rfid_reader")),
        (&[("http", "title", "METTLER TOLEDO IND570")], Weak::default(), "logistics", Some("industrial_scale")),
        (&[("http", "title", "Vehicle-mount computer VC8300")], Weak::default(), "logistics", Some("forklift_terminal")),
        (&[("http", "title", "MiR250 robot interface")], Weak::default(), "logistics", Some("agv_amr")),
        (&[("http", "title", "Vocollect Talkman A730x")], Weak::default(), "logistics", Some("voice_picking_terminal")),
    ];
    for (items, weak, category, expected) in cases {
        let c = classify(&obs(items), weak);
        assert_eq!(c.category, *category, "{items:?}");
        assert!(!c.is_iot, "{items:?}");
        assert_eq!(kind(&c), *expected, "{items:?}");
        assert_eq!(kinds::sector(c.category, kind(&c)), Some("logistics"), "{items:?}");
    }
    // a forklift maker's OUI with its fleet manager on the device's own page
    let c = classify(&obs(&[("http", "title", "Jungheinrich forklift fleet manager")]), &Weak::default());
    assert_eq!((c.category, c.vendor.as_str()), ("logistics", "Jungheinrich"));
}

#[test]
fn office_devices_are_recognised() {
    let cases: &[(&[(&str, &str, &str)], &str, Option<&str>, bool)] = &[
        (&[("upnp", "manufacturer", "Yealink"), ("upnp", "model_name", "SIP-T54W")], "voip", Some("voip_phone"), true),
        (&[("http", "title", "Polycom VVX 450")], "voip", Some("voip_phone"), true),
        (&[("http", "title", "Gigaset N670 IP PRO DECT")], "voip", Some("dect_base"), true),
        (&[("http", "title", "Auerswald COMpact 5500R")], "voip", Some("ip_pbx"), true),
        (&[("http", "title", "Aruba Instant AP-505")], "router_ap", Some("access_point"), false),
        (&[("http", "title", "Omada EAP245 access point")], "router_ap", Some("access_point"), false),
        (&[("http", "title", "FortiGate 60F firewall")], "router_ap", Some("firewall"), false),
        (&[("http", "title", "Synology DiskStation DS920+")], "nas", Some("nas"), false),
        (&[("http", "title", "HID Global VertX EVO V1000")], "access_control", Some("access_controller"), true),
        (&[("http", "title", "Comelit IP door station")], "access_control", Some("door_intercom"), true),
        (&[("http", "title", "BTicino Classe 300 videocitofono")], "access_control", Some("door_intercom"), true),
        (&[("http", "title", "AXIS P3245-V Network Camera")], "camera", Some("ip_camera"), true),
        (&[("http", "title", "Barco ClickShare CX-50")], "av_conference", Some("conference_system"), true),
        (&[("http", "title", "Crestron CP4 control processor"), ("tls", "subject_o", "Crestron Electronics")], "av_conference", Some("av_controller"), true),
        (&[("http", "title", "EPSON EB-L520U Projector"), ("tls", "subject_o", "Seiko Epson")], "av_conference", Some("projector_display"), true),
        (&[("http", "title", "Logitech Rally Bar")], "av_conference", Some("conference_system"), true),
        (&[("mdns", "service", "_ipp._tcp"), ("mdns", "ty", "Kyocera ECOSYS M5526cdw")], "printer", Some("multifunction_printer"), false),
        (&[("mdns", "service", "_ipp._tcp"), ("mdns", "ty", "RICOH IM C3000")], "printer", Some("multifunction_printer"), false),
        (&[("mdns", "service", "_ipp._tcp"), ("mdns", "ty", "Lexmark MS521dn")], "printer", Some("network_printer"), false),
        (&[("upnp", "friendly_name", "Mario's MacBook Pro"), ("mdns", "service", "_smb._tcp")], "computer", Some("laptop"), false),
    ];
    for (items, category, expected, is_iot) in cases {
        let c = classify(&obs(items), &Weak::default());
        assert_eq!((c.category, c.is_iot), (*category, *is_iot), "{items:?}");
        assert_eq!(kind(&c), *expected, "{items:?}");
        assert_eq!(kinds::sector(c.category, kind(&c)), Some("corporate"), "{items:?}");
    }
}

#[test]
fn office_and_home_devices_are_not_called_industrial() {
    let not_industrial: &[(&[(&str, &str, &str)], Weak, &str)] = &[
        // an office PC whose user is called Simatic, and one with "PLC" in its hostname
        (&[("mdns", "service", "_smb._tcp")], weak("Dell Inc.", "PLC-UFFICIO-ROSSI"), "computer"),
        (&[("upnp", "friendly_name", "DESKTOP-ABB12")], weak("Lenovo", ""), "computer"),
        // a powerline adapter, called "PLC" in Italy
        (&[("http", "title", "devolo Magic 2 WiFi - adattatore PLC")], weak("devolo AG", ""), "unknown"),
        // Siemens home appliances, through Home Connect: the longer brand wins
        (&[("http", "title", "Siemens Hausgeräte Home Connect")], Weak::default(), "smart_appliance"),
        // Siemens Healthineers stays medical
        (&[("tls", "subject_o", "Siemens Healthineers AG")], Weak::default(), "medical"),
        // a Mitsubishi Electric air conditioner adapter
        (&[("http", "title", "MELCloud Wi-Fi interface")], weak("Mitsubishi Electric Corporation", ""), "unknown"),
        // a Zebra in a zoo's web page is not a printer maker
        (&[("http", "title", "Zebra cam - live from the savannah"), ("ports", "port.554", "open")], Weak::default(), "camera"),
        // an office stapler, a German still life and a Toyota car
        (&[("http", "title", "Stapler order form")], Weak::default(), "unknown"),
        (&[("http", "title", "Still life gallery")], Weak::default(), "unknown"),
        (&[("http", "title", "Toyota Yaris owner portal")], Weak::default(), "unknown"),
        // an API server named like the French PLC, a person called Rob
        (&[], weak("Dell Inc.", "api-gateway-01"), "unknown"),
        (&[], weak("Apple, Inc.", "rob-macbook"), "unknown"),
        // a Synology RackStation is not a ring scanner
        (&[("http", "title", "Synology RackStation RS1221+")], Weak::default(), "nas"),
        // a sick day form and a Pilz (mushroom) recipe
        (&[("http", "title", "Sick leave request")], Weak::default(), "unknown"),
        (&[("http", "title", "Pilz Risotto Rezept")], Weak::default(), "unknown"),
    ];
    for (items, weak, expected) in not_industrial {
        let c = classify(&obs(items), weak);
        assert_eq!(c.category, *expected, "{items:?} {weak:?}");
    }
}

#[test]
fn hostile_names_only_label() {
    let evil = "<img src=x onerror=alert(1)> SIMATIC S7-1500 \u{202E}";
    let c = classify(&obs(&[("http", "title", evil), ("snmp", "sys_descr", "<script>x</script> SCALANCE")]), &weak("Siemens AG <b>", "<b>PLC-1</b>"));
    assert_eq!(c.category, "industrial");
    assert!(!c.is_iot);
    assert!(c.evidence.iter().all(|used| !used.value.contains('\u{202E}') && used.value.chars().count() <= 128));
}

#[test]
fn snmp_enterprise_numbers_name_the_maker() {
    let c = classify(&obs(&[("snmp", "sys_object_id", "1.3.6.1.4.1.13576.10.1")]), &Weak::default());
    assert_eq!((c.category, c.vendor.as_str()), ("industrial", "WAGO"));
    let c = classify(&obs(&[("snmp", "sys_object_id", "1.3.6.1.4.1.9.1.1208")]), &Weak::default());
    assert_eq!(c.category, "unknown");
}

// ---- database and routes ----

const PLC: &str = "00:0E:8C:00:00:01";
const SWITCH: &str = "00:80:63:00:00:02";
const PC: &str = "AA:BB:CC:00:00:03";

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    app
}

async fn scan(app: &TestApp, devices: Value) {
    sqlx::query("INSERT INTO lan_scan_history (subnet, devices_json) VALUES ('10.40.0.0/24', ?)").bind(devices.to_string()).execute(&app.pool).await.unwrap();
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

#[tokio::test]
async fn an_industrial_device_of_the_last_scan_gets_a_row_and_no_alert() {
    let app = app("iot-sectors-scan").await;
    omnia_backend_rust::snmp::store::ensure_tables(&app.pool).await.unwrap();
    sqlx::query(
        "INSERT INTO snmp_devices (name, ip, version, created_at, sys_descr, sys_object_id) \
         VALUES ('core', '10.40.0.2', 'v2c', '2026-11-10', 'Hirschmann MACH4002 industrial switch', '1.3.6.1.4.1.248.14')",
    )
    .execute(&app.pool)
    .await
    .unwrap();
    scan(
        &app,
        json!([
            { "ip_address": "10.40.0.10", "mac_address": PLC, "vendor": "Siemens AG", "hostname": "PLC-LINEA3" },
            { "ip_address": "10.40.0.2", "mac_address": SWITCH, "vendor": "", "hostname": "core-sw" },
            { "ip_address": "10.40.0.30", "mac_address": PC, "vendor": "Dell Inc.", "hostname": "PLC-UFFICIO" },
        ]),
    )
    .await;
    assert_eq!(classify::classify_all(&app.pool).await.unwrap(), 2);
    let rows: Vec<(String, String, String, bool)> = sqlx::query_as("SELECT mac, category, vendor, is_iot FROM iot_devices ORDER BY mac").fetch_all(&app.pool).await.unwrap();
    assert_eq!(rows, vec![(PLC.into(), "industrial".into(), "Siemens".into(), false), (SWITCH.into(), "industrial".into(), "Hirschmann".into(), false)]);

    // a label only: no alert, no OT inventory row (proposed only inside an industrial network)
    omnia_backend_rust::iot::policy::check_all(&app.ctx).await.unwrap();
    let threats: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM Network_Threats").fetch_one(&app.pool).await.unwrap();
    assert_eq!(threats, 0);

    let viewer = session_with_user(&app.pool, "viewer", "Viewer").await;
    let (status, body) = call(&app, &viewer, "GET", "/api/iot/devices", None).await;
    assert_eq!(status, StatusCode::OK);
    let switch = body["devices"].as_array().unwrap().iter().find(|d| d["mac"] == SWITCH).unwrap().clone();
    assert_eq!((switch["kind"].as_str(), switch["sector"].as_str()), (Some("industrial_switch"), Some("manufacturing")));
    assert_eq!(switch["ot_inventory"], Value::Null, "no industrial network is declared yet");

    // not proposed: an Admin cannot add it, nothing is created
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    let (status, body) = call(&app, &admin, "POST", &format!("/api/iot/devices/{PLC}/ot-inventory"), None).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("not_proposed")));
    let (status, _) = call(&app, &viewer, "POST", &format!("/api/iot/devices/{PLC}/ot-inventory"), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(&app, &admin, "POST", "/api/iot/devices/nope/ot-inventory", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // once listed (the OT inventory found it), the device says so
    use omnia_backend_rust::ot_assets::{add_discovered, DiscoveredDevice, OtAdded, SOURCE_IOT};
    let plc = DiscoveredDevice { ip: "10.40.0.10", mac: PLC, vendor: "Siemens", model: "S7-1500 <b>", ..Default::default() };
    let first = add_discovered(&app.pool, &plc, SOURCE_IOT).await.unwrap();
    assert!(matches!(first, OtAdded::Created(_)));
    assert_eq!(add_discovered(&app.pool, &DiscoveredDevice { model: "", ..plc.clone() }, SOURCE_IOT).await.unwrap(), OtAdded::Existing(first.id()), "never twice");
    let (_, body) = call(&app, &viewer, "GET", &format!("/api/iot/devices/{PLC}"), None).await;
    assert_eq!(body["device"]["ot_inventory"], "listed");
    let (status, body) = call(&app, &admin, "POST", &format!("/api/iot/devices/{PLC}/ot-inventory"), None).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("already_listed")));
    let source: String = sqlx::query_scalar("SELECT source FROM ot_assets WHERE ip = '10.40.0.10'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(source, "iot");
}

#[tokio::test]
async fn the_fingerprint_answers_from_the_classifier_without_invented_percentages() {
    let app = app("iot-sectors-fingerprint").await;
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    // a listener on a Modbus-like port: the old table said "PLC Siemens, 98%"; nothing connects now
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (status, body) = call(&app, &admin, "POST", "/api/fleet/assets/fingerprint-ip", Some(json!({ "ip": "127.0.0.1" }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({ "ip": "127.0.0.1", "recognised": false, "category": "unknown", "kind": null, "sector": null, "vendor": "", "model": "", "confidence": 0, "evidence": [] }));
    let accepted = tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept()).await;
    assert!(accepted.is_err(), "the fingerprint opened a connection");

    // a device the last scan saw: its weak evidence, with the classifier's confidence
    scan(&app, json!([{ "ip_address": "10.40.0.10", "mac_address": PLC, "vendor": "Siemens AG", "hostname": "PLC-LINEA3" }])).await;
    let (status, body) = call(&app, &admin, "POST", "/api/fleet/assets/fingerprint-ip", Some(json!({ "ip": " 10.40.0.10 " }))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((body["recognised"].as_bool(), body["category"].as_str(), body["vendor"].as_str()), (Some(true), Some("industrial"), Some("Siemens")));
    assert_eq!(body["sector"], "manufacturing");
    let confidence = body["confidence"].as_i64().unwrap();
    assert!((10..=i64::from(WEAK_CAP)).contains(&confidence), "{confidence}");
    assert!(body["evidence"].as_array().unwrap().iter().all(|used| used["source"] == "oui" || used["source"] == "hostname"));
    assert!(!body.to_string().contains('%'), "no percentage: {body}");

    // a stored classification wins over the scan
    omnia_backend_rust::iot::db::record_observation(&app.pool, PLC, "10.40.0.10", "http", "title", "SIMATIC S7-1500").await.unwrap();
    classify::classify_all(&app.pool).await.unwrap();
    let (_, body) = call(&app, &admin, "POST", "/api/fleet/assets/fingerprint-ip", Some(json!({ "ip": "10.40.0.10" }))).await;
    assert_eq!(body["kind"], "plc");
    assert!(body["confidence"].as_i64().unwrap() > i64::from(WEAK_CAP));
}

#[tokio::test]
async fn the_triage_proposal_gets_the_kind_as_a_suggestion() {
    let app = app("iot-sectors-triage").await;
    let entry = omnia_backend_rust::automation_log::NewEntry {
        activity: "new_device_triage".into(),
        action: "register_device".into(),
        target: PC.into(),
        level: "suggest".into(),
        status: "proposed".into(),
        reason: "risk_unknown".into(),
        actor: "omnia".into(),
        details: json!({ "mac": PC, "ip": "10.40.0.31", "suggested_type": null }),
        undo: None,
    };
    omnia_backend_rust::automation_log::record(&app.ctx, entry).await.unwrap();
    for (source, key, value) in [("upnp", "manufacturer", "Zebra Technologies"), ("upnp", "model_name", "TC52")] {
        omnia_backend_rust::iot::db::record_observation(&app.pool, PC, "10.40.0.31", source, key, value).await.unwrap();
    }
    classify::classify_all(&app.pool).await.unwrap();
    let stored: String = sqlx::query_scalar("SELECT details_json FROM automation_log WHERE target = ?").bind(PC).fetch_one(&app.pool).await.unwrap();
    let stored: Value = serde_json::from_str(&stored).unwrap();
    assert_eq!((stored["iot_category"].as_str(), stored["iot_kind"].as_str()), (Some("logistics"), Some("handheld_terminal")));
}
