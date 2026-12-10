// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Medical devices in the IoT classifier (session 19b): the fixed rules on synthetic evidence.
//! A medical maker's OUI is enough for the label `medical` (low confidence, never IoT); a hostname
//! alone never is; converters are named but not called medical; other devices keep their category.
//! A medical device of the last LAN scan gets its row without any probe answer, and the label
//! raises no alert and changes nothing in the inventory.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::iot::classify::{self, classify, medical_kind, Classification, Observation, Weak};
use omnia_backend_rust::iot::policy;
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
    medical_kind(c.category, &c.vendor, &c.model, &serde_json::to_string(&c.evidence).unwrap())
}

// ---- the rules ----

/// The OUI vendor string of each maker family, and the vendor Omnia shows.
const MAKERS: &[(&str, &str)] = &[
    ("GE Healthcare", "GE HealthCare"),
    ("GE Medical Systems Information Technologies", "GE HealthCare"),
    ("Philips Medical Systems", "Philips Healthcare"),
    ("Draegerwerk AG & Co. KGaA", "Dräger"),
    ("Dräger Medical GmbH", "Dräger"),
    ("Shenzhen Mindray Bio-Medical Electronics Co., Ltd.", "Mindray"),
    ("Siemens Healthcare GmbH", "Siemens Healthineers"),
    ("Siemens Healthineers AG", "Siemens Healthineers"),
    ("B. Braun Melsungen AG", "B. Braun"),
    ("Fresenius Medical Care", "Fresenius"),
    ("Fresenius Kabi AG", "Fresenius"),
    ("Baxter Healthcare", "Baxter"),
    ("Hill-Rom", "Baxter"),
    ("Nihon Kohden Corporation", "Nihon Kohden"),
    ("Hamilton Medical AG", "Hamilton Medical"),
    ("Maquet Critical Care AB", "Getinge"),
    ("ZOLL Medical Corporation", "Zoll"),
    ("Stryker Corporation", "Stryker"),
    ("Carestream Health, Inc.", "Carestream"),
    ("Canon Medical Systems Corporation", "Canon Medical"),
    ("Toshiba Medical Systems Corporation", "Canon Medical"),
    ("FUJIFILM Healthcare Corporation", "Fujifilm Healthcare"),
    ("FUJIFILM SonoSite, Inc.", "Fujifilm Healthcare"),
    ("Olympus Medical Systems Corp.", "Olympus Medical"),
    ("KARL STORZ SE & Co. KG", "Karl Storz"),
    ("Becton, Dickinson and Company", "BD"),
    ("CareFusion", "BD"),
    ("ICU Medical, Inc.", "ICU Medical"),
    ("Roche Diagnostics GmbH", "Roche Diagnostics"),
    ("Abbott Diabetes Care", "Abbott"),
    ("Sysmex Corporation", "Sysmex"),
    ("Beckman Coulter, Inc.", "Beckman Coulter"),
    ("Esaote S.p.A.", "Esaote"),
    ("Ziehm Imaging GmbH", "Ziehm"),
    ("Löwenstein Medical Technology GmbH + Co. KG", "Löwenstein Medical"),
    ("SCHILLER AG", "Schiller"),
    ("BIOMERIEUX", "bioMérieux"),
    ("Sebia", "Sebia"),
    ("Diagnostica Stago", "Stago"),
    ("Instrumentation Laboratory", "Werfen"),
    ("SEDECAL", "Sedecal"),
];

#[test]
fn every_medical_maker_is_recognised_from_its_oui_with_low_confidence() {
    for (oui, vendor) in MAKERS {
        let c = classify(&[], &weak(oui, ""));
        assert_eq!((c.category, c.vendor.as_str(), c.is_iot), ("medical", *vendor, false), "{oui}");
        assert!((10..=WEAK_CAP).contains(&c.confidence), "{oui}: {}", c.confidence);
        assert!(c.evidence.iter().all(|used| used.source == "oui"), "{oui}");
    }
}

#[test]
fn a_maker_named_by_the_device_itself_counts_more_than_its_oui() {
    for (name, vendor) in MAKERS {
        let c = classify(&obs(&[("tls", "subject_o", name)]), &Weak::default());
        assert_eq!((c.category, c.vendor.as_str(), c.is_iot), ("medical", *vendor, false), "{name}");
        assert!(c.confidence > WEAK_CAP, "{name}: {}", c.confidence);
    }
}

#[test]
fn converter_makers_are_named_but_not_called_medical() {
    for (oui, vendor) in [("Lantronix", "Lantronix"), ("Moxa Inc.", "Moxa"), ("Digi International", "Digi"), ("silex technology, Inc.", "Silex")] {
        let c = classify(&[], &weak(oui, "INFUSOMAT-03"));
        assert_eq!((c.category, c.vendor.as_str()), ("unknown", vendor), "{oui}");
        // the same box answering on its web page in a factory
        let c = classify(&obs(&[("http", "title", &format!("{oui} device server"))]), &Weak::default());
        assert_ne!(c.category, "medical", "{oui}");
    }
}

#[test]
fn a_hostname_alone_never_makes_a_device_medical() {
    let names = [
        "INTELLIVUE-MX800-12", "INFUSOMAT-03", "PERFUSOR7", "SPACECOM-ICU1", "ALARIS-GW", "CARESCAPE-B650", "EVITA-V500", "SOMATOM-GO", "MAGNETOM-SOLA",
        "ACUSON-S2000", "LOGIQ-E10", "VIVID-E95", "CT-02", "MR-01", "US-ECO3", "XR-ROOM1", "PACS-SRV",
        // many medical words, and a medical maker's name, are still one hostname
        "pacs-intellivue-infusomat-somatom", "draeger-evita-4", "philips medical systems intellivue",
    ];
    for name in names {
        let c = classify(&[], &weak("", name));
        assert_eq!(c.category, "unknown", "{name}");
        assert!(!c.is_iot && c.confidence <= WEAK_CAP, "{name}: {}", c.confidence);
        // the same name on a PC maker's card
        assert_eq!(classify(&[], &weak("Dell Inc.", name)).category, "unknown", "{name}");
    }
}

#[test]
fn oui_and_hostname_together_stay_weak_and_tell_the_kind() {
    let cases = [
        ("Siemens Healthcare GmbH", "CT-02", Some("imaging")),
        ("GE Healthcare", "LOGIQ-E10", Some("imaging")),
        ("B. Braun Melsungen AG", "INFUSOMAT-03", Some("infusion_pump")),
        ("Draegerwerk AG & Co. KGaA", "EVITA-V500", Some("ventilator")),
        ("Philips Medical Systems", "INTELLIVUE-MX800-12", Some("patient_monitor")),
        ("Fresenius Medical Care", "multifiltrate-7", Some("dialysis")),
        ("Sysmex Corporation", "", Some("lab_analyser")),
        ("Hamilton Medical AG", "", Some("ventilator")),
        ("Carestream Health, Inc.", "PACS-SRV", Some("imaging")),
        ("Draegerwerk AG & Co. KGaA", "", None),
    ];
    for (oui, hostname, expected) in cases {
        let c = classify(&[], &weak(oui, hostname));
        assert_eq!(c.category, "medical", "{oui} {hostname}");
        assert!(c.confidence <= WEAK_CAP, "{oui} {hostname}: {}", c.confidence);
        assert_eq!(kind(&c), expected, "{oui} {hostname}");
        assert_eq!(c.evidence.iter().any(|used| used.rule == "hostname_medical"), !hostname.is_empty(), "{oui} {hostname}");
    }
}

#[test]
fn what_a_device_says_about_itself_is_strong_evidence() {
    let c = classify(&obs(&[("http", "title", "Philips IntelliVue MX800"), ("tls", "subject_o", "Philips Medical Systems")]), &Weak::default());
    assert_eq!((c.category, c.vendor.as_str(), c.is_iot), ("medical", "Philips Healthcare", false));
    assert!(c.confidence > WEAK_CAP, "{}", c.confidence);
    assert_eq!(kind(&c), Some("patient_monitor"));

    let c = classify(&obs(&[("mdns", "service", "_dicom._tcp.local"), ("mdns", "instance", "SOMATOM go.Up")]), &Weak::default());
    assert_eq!(c.category, "medical");
    assert_eq!(kind(&c), Some("imaging"));

    // a serial converter with a medical name on its own page, behind a pump
    let c = classify(&obs(&[("http", "title", "Lantronix XPort - Infusomat bay 3")]), &Weak::default());
    assert_eq!((c.category, c.vendor.as_str()), ("medical", "Lantronix"));
}

#[test]
fn other_devices_are_not_called_medical() {
    let not_medical: &[(&[(&str, &str, &str)], Weak, &str)] = &[
        // a German TV: "Zoll" is an inch
        (&[("upnp", "manufacturer", "Samsung Electronics"), ("upnp", "model_description", "55 Zoll Smart TV"), ("upnp", "device_type", "urn:schemas-upnp-org:device:MediaRenderer:1")], Weak::default(), "tv_media"),
        // a smart fan: "Ventilator" in German
        (&[("http", "title", "Ventilator Wohnzimmer"), ("mdns", "service", "_hap._tcp")], Weak::default(), "smart_plug_light"),
        // an office PC that someone named like a modality
        (&[("mdns", "service", "_smb._tcp")], weak("Dell Inc.", "CT-WORKSTATION-01"), "computer"),
        // the printer maker, and its medical sister company only when the name says so
        (&[("mdns", "service", "_ipp._tcp"), ("mdns", "ty", "Canon PIXMA TS8350")], weak("CANON INC.", ""), "printer"),
        (&[("upnp", "manufacturer", "Signify"), ("upnp", "model_name", "Philips hue bridge 2015")], Weak::default(), "hub"),
        (&[("upnp", "friendly_name", "Baxter's MacBook Pro")], weak("Apple, Inc.", "baxters-macbook"), "computer"),
        (&[("http", "title", "Come evitare le code allo sportello"), ("http", "server", "nginx")], Weak::default(), "unknown"),
        (&[("upnp", "manufacturer", "Hikvision"), ("upnp", "model_name", "DS-2CD2032-I")], Weak::default(), "camera"),
        (&[], weak("Philips Lighting BV", ""), "unknown"),
        // the industrial maker (session 19e): industrial, never medical
        (&[], weak("Siemens AG", "S7-1500"), "industrial"),
        (&[], weak("FUJIFILM Business Innovation Corp.", ""), "unknown"),
    ];
    for (items, weak, expected) in not_medical {
        let c = classify(&obs(items), weak);
        assert_eq!(c.category, *expected, "{items:?} {weak:?}");
        assert_eq!(kind(&c), None, "{items:?}");
    }
    let c = classify(&obs(&[("mdns", "service", "_ipp._tcp"), ("mdns", "ty", "Canon PIXMA TS8350")]), &weak("CANON INC.", ""));
    assert_eq!(c.vendor, "Canon");
    assert_eq!(classify(&[], &weak("Canon Medical Systems Corporation", "")).vendor, "Canon Medical");
}

#[test]
fn hostile_names_only_label() {
    let evil = "<img src=x onerror=alert(1)> INTELLIVUE \u{202E}";
    // the scan's vendor and hostname reach the classifier already cleaned (`evidence::clean`)
    let c = classify(&obs(&[("http", "title", evil)]), &weak("Philips Medical Systems <script>", "<b>INTELLIVUE</b>"));
    assert_eq!(c.category, "medical");
    assert!(c.evidence.iter().all(|used| !used.value.contains('\u{202E}') && used.value.chars().count() <= 128));
    assert!(!c.is_iot);
}

// ---- database: a medical device of the last scan, without any probe answer ----

const MONITOR: &str = "00:09:FB:00:00:01";
const LAPTOP: &str = "AA:BB:CC:00:00:09";

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    app
}

async fn scan(app: &TestApp, devices: Value) {
    sqlx::query("INSERT INTO lan_scan_history (subnet, devices_json) VALUES ('10.30.0.0/24', ?)").bind(devices.to_string()).execute(&app.pool).await.unwrap();
}

async fn devices(app: &TestApp) -> Value {
    let token = common::session_with_user(&app.pool, "viewer", "Viewer").await;
    let request = Request::builder().uri("/api/iot/devices").header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await["devices"].clone()
}

#[tokio::test]
async fn a_medical_device_of_the_last_scan_gets_a_row_without_any_probe_answer() {
    let app = app("iot-medical-scan").await;
    // nothing scanned, nothing probed: no table is created
    assert_eq!(classify::classify_all(&app.pool).await.unwrap(), 0);
    assert!(!omnia_backend_rust::iot::db::schema_present(&app.pool).await.unwrap());

    sqlx::query("INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address) VALUES ('Monitor letto 4', 'PC Industriale', 'Terapia intensiva', ?, '10.30.0.21')")
        .bind(MONITOR)
        .execute(&app.pool)
        .await
        .unwrap();
    scan(
        &app,
        json!([
            { "ip_address": "10.30.0.21", "mac_address": MONITOR.to_lowercase(), "vendor": "Philips Medical Systems", "hostname": "INTELLIVUE-MX800-12" },
            { "ip_address": "10.30.0.40", "mac_address": LAPTOP, "vendor": "Dell Inc.", "hostname": "CT-WORKSTATION-01" },
            { "ip_address": "10.30.0.41", "mac_address": "AA:BB:CC:00:00:0A", "vendor": "Hangzhou Hikvision Digital Technology Co.,Ltd.", "hostname": "ipcam-ingresso" },
            { "ip_address": "10.30.0.2", "mac_address": "00:09:FB:00:00:02", "vendor": "Philips Medical Systems", "hostname": "omnia", "is_host_server": true },
            { "ip_address": "10.30.0.50", "mac_address": "GEN-10-30-0-50", "vendor": "Draegerwerk AG & Co. KGaA", "hostname": "EVITA-4" },
        ]),
    )
    .await;

    assert_eq!(classify::classify_all(&app.pool).await.unwrap(), 1);
    assert_eq!(classify::classify_all(&app.pool).await.unwrap(), 0, "nothing changed");
    let rows: Vec<(String, String, String, String, i64, bool, Option<i64>)> =
        sqlx::query_as("SELECT mac, ip, category, vendor, confidence, is_iot, asset_id FROM iot_devices").fetch_all(&app.pool).await.unwrap();
    assert_eq!(rows.len(), 1, "only the medical device: {rows:?}");
    let (mac, ip, category, vendor, confidence, is_iot, asset_id) = rows[0].clone();
    assert_eq!((mac.as_str(), ip.as_str(), category.as_str(), vendor.as_str(), is_iot), (MONITOR, "10.30.0.21", "medical", "Philips Healthcare", false));
    assert!(confidence <= i64::from(WEAK_CAP));
    assert!(asset_id.is_some(), "linked to the registered device");

    // a label only: no alert, and the inventory keeps what a person wrote
    policy::check_all(&app.ctx).await.unwrap();
    let threats: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM Network_Threats").fetch_one(&app.pool).await.unwrap();
    assert_eq!(threats, 0);
    let kind: String = sqlx::query_scalar("SELECT Tipo_Dispositivo FROM Asset_Hardware WHERE MAC_Address = ?").bind(MONITOR).fetch_one(&app.pool).await.unwrap();
    assert_eq!(kind, "PC Industriale");

    let listed = devices(&app).await;
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["category"], "medical");
    assert_eq!(listed[0]["medical_kind"], "patient_monitor");
    assert_eq!(listed[0]["is_iot"], false);
    assert_eq!(listed[0]["exposure"], json!([]));

    // a later scan no longer says medical: the row follows, it is not left behind as medical
    scan(&app, json!([{ "ip_address": "10.30.0.21", "mac_address": MONITOR, "vendor": "Dell Inc.", "hostname": "pc-reception" }])).await;
    assert_eq!(classify::classify_all(&app.pool).await.unwrap(), 1);
    let listed = devices(&app).await;
    assert_eq!(listed[0]["category"], "unknown");
    assert_eq!(listed[0]["medical_kind"], Value::Null);
}

#[tokio::test]
async fn a_probed_device_keeps_its_own_classification_and_others_get_no_kind() {
    let app = app("iot-medical-probed").await;
    for (source, key, value) in [("upnp", "manufacturer", "Hikvision"), ("upnp", "model_name", "DS-2CD2032-I"), ("ports", "port.554", "open")] {
        omnia_backend_rust::iot::db::record_observation(&app.pool, "AA:BB:CC:00:00:01", "10.30.0.5", source, key, value).await.unwrap();
    }
    for (source, key, value) in [("http", "title", "B. Braun SpaceCom"), ("tls", "subject_o", "B. Braun Melsungen AG")] {
        omnia_backend_rust::iot::db::record_observation(&app.pool, "AA:BB:CC:00:00:02", "10.30.0.6", source, key, value).await.unwrap();
    }
    scan(&app, json!([{ "ip_address": "10.30.0.5", "mac_address": "AA:BB:CC:00:00:01", "vendor": "Philips Medical Systems", "hostname": "" }])).await;
    assert_eq!(classify::classify_all(&app.pool).await.unwrap(), 2);
    let listed = devices(&app).await;
    let by_mac = |mac: &str| listed.as_array().unwrap().iter().find(|d| d["mac"] == mac).cloned().unwrap();
    // what the camera says about itself outweighs a medical OUI
    assert_eq!(by_mac("AA:BB:CC:00:00:01")["category"], "camera");
    assert_eq!(by_mac("AA:BB:CC:00:00:01")["medical_kind"], Value::Null);
    let pump = by_mac("AA:BB:CC:00:00:02");
    assert_eq!((pump["category"].as_str(), pump["vendor"].as_str(), pump["medical_kind"].as_str()), (Some("medical"), Some("B. Braun"), Some("infusion_pump")));
    assert_eq!(pump["is_iot"], false);
}
