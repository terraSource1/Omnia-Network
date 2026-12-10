// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Real threat intelligence: the feed parsers on small hand-made fixtures, a bad download never
//! replaces the last good copy, IP and CIDR lookups name the real source, the builtin fallback is
//! used only without copies, the status route, the quarantine re-apply after a reboot and the
//! proxy-ARP cases. No network access: the downloader is injected. iptables is a fake that fails
//! as an unprivileged process does.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::arp_guard::{decide, ArpDecision};
use omnia_backend_rust::threat_feeds::{self, Format, SOURCES};
use omnia_backend_rust::{host_firewall, sessions, threat_intel};
use std::path::{Path, PathBuf};
use tower::ServiceExt;

/// The feed state is process-wide: the tests that load copies take turns.
static FEEDS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn fixture(id: &str) -> Vec<u8> {
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/threat_feeds").join(format!("{id}.txt"))).unwrap()
}

fn source(id: &str) -> &'static threat_feeds::FeedSource {
    SOURCES.iter().find(|s| s.id == id).unwrap()
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("omnia-feeds-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn parsers_read_the_fixtures() {
    let feodo = threat_feeds::parse(Format::PlainIps, &fixture("feodo")).unwrap();
    assert_eq!(feodo.len(), 2);
    let drop = threat_feeds::parse(Format::SpamhausJson, &fixture("spamhaus_drop")).unwrap();
    assert_eq!(drop.len(), 3);
    let first = drop[0];
    assert_eq!((std::net::Ipv4Addr::from(first.0), std::net::Ipv4Addr::from(first.1)), ("203.0.113.0".parse().unwrap(), "203.0.113.127".parse().unwrap()));
    // the abuse.ch format with no entries at all (an empty dataset) is still a valid list
    assert_eq!(threat_feeds::parse(Format::PlainIps, b"# DstIP\n# END 0 entries").unwrap().len(), 0);
}

#[test]
fn bad_downloads_keep_the_last_good_copy() {
    let dir = temp_dir("keep");
    let (feodo, drop) = (source("feodo"), source("spamhaus_drop"));
    assert_eq!(threat_feeds::store_download(&dir, feodo, Ok(fixture("feodo"))), Ok(2));
    assert_eq!(threat_feeds::store_download(&dir, drop, Ok(fixture("spamhaus_drop"))), Ok(3));
    let stored = |id: &str| std::fs::read(dir.join(format!("{id}.txt"))).unwrap();

    let html = b"<!DOCTYPE html><html><body>Service unavailable</body></html>".to_vec();
    let oversized = vec![b'#'; feodo.max_bytes + 1];
    for bad in [Ok(html.clone()), Ok(oversized), Ok(Vec::new()), Ok(b"198.51.100.7\nnot an address\n".to_vec()), Ok(vec![0xff, 0xfe]), Err("timeout".to_string())] {
        assert!(threat_feeds::store_download(&dir, feodo, bad).is_err());
        assert_eq!(stored("feodo"), fixture("feodo"));
    }
    // a truncated DROP list (no metadata record) and an HTML answer are refused too
    let truncated = b"{\"cidr\":\"203.0.113.0/25\",\"sblid\":\"SBL1\"}\n".to_vec();
    for bad in [Ok(truncated), Ok(html)] {
        assert!(threat_feeds::store_download(&dir, drop, bad).is_err());
        assert_eq!(stored("spamhaus_drop"), fixture("spamhaus_drop"));
    }
    assert!(!dir.join("feodo.part").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn lookups_name_the_real_source_and_builtin_is_only_a_fallback() {
    let _turn = FEEDS.lock().await;
    // downloads are allowed without a stored egress policy only in a test run (egress::allowed)
    std::env::set_var("OMNIA_TESTING", "1");
    let dir = temp_dir("lookup");
    // no copies yet: the builtin entries answer, labelled as such
    threat_feeds::configure(dir.clone());
    let builtin = threat_intel::check_ip_details("185.156.73.54").unwrap();
    assert_eq!(builtin["feed"], threat_intel::BUILTIN);
    assert_eq!(threat_intel::stats()["feeds"], serde_json::json!([threat_intel::BUILTIN]));

    // the downloader is injected: no network
    let outcomes = threat_feeds::refresh_due(&dir, |s| async move { Ok(fixture(s.id)) }).await;
    assert_eq!(outcomes, vec![("feodo", Ok(2)), ("spamhaus_drop", Ok(3))]);
    // fresh copies are not due again
    assert!(threat_feeds::refresh_due(&dir, |_| async { Err::<Vec<u8>, _>("must not be called".to_string()) }).await.is_empty());

    let exact = threat_intel::check_ip_details("198.51.100.7").unwrap();
    assert_eq!((exact["feed"].as_str(), exact["severity"].as_str(), exact["type"].as_str()), (Some("abuse.ch Feodo Tracker"), Some("CRITICAL"), Some("exact_ip_match")));
    let cidr = threat_intel::check_ip_details("203.0.113.77").unwrap();
    assert_eq!(cidr["feed"], "Spamhaus DROP");
    assert_eq!(cidr["matched_subnet"], "203.0.113.0/25");
    assert_eq!(cidr["type"], "subnet_cidr_match");
    assert_eq!(threat_intel::check_ip("100.64.11.255").unwrap().feed, "Spamhaus DROP");
    assert_eq!(threat_intel::check_ip("203.0.113.200").unwrap().feed, "abuse.ch Feodo Tracker");
    for clean in ["203.0.113.128", "100.64.12.0", "8.8.8.8", "192.168.1.10", "not-an-ip", "2001:db8::1"] {
        assert_eq!(threat_intel::check_ip(clean), None, "{clean}");
    }
    // with real copies the builtin entries are no longer used
    assert_eq!(threat_intel::check_ip("185.156.73.54"), None);
    let stats = threat_intel::stats();
    assert_eq!(stats["feeds"], serde_json::json!(["abuse.ch Feodo Tracker", "Spamhaus DROP"]));
    assert_eq!(stats["active_feeds_count"], 2);

    // a failed refresh later keeps answering from the last good copy
    std::fs::write(dir.join("feodo.txt"), fixture("feodo")).unwrap();
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(7 * 60 * 60);
    std::fs::File::options().write(true).open(dir.join("feodo.txt")).unwrap().set_modified(old).unwrap();
    let outcomes = threat_feeds::refresh_due(&dir, |_| async { Ok(b"<html>blocked</html>".to_vec()) }).await;
    assert_eq!(outcomes.len(), 1);
    assert!(outcomes[0].1.is_err());
    assert_eq!(threat_intel::check_ip("198.51.100.7").unwrap().feed, "abuse.ch Feodo Tracker");
    // and is not retried within the hour
    assert!(threat_feeds::refresh_due(&dir, |_| async { Ok(fixture("feodo")) }).await.is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn status_route_lists_each_source_with_its_licence() {
    let _turn = FEEDS.lock().await;
    // downloads are allowed without a stored egress policy only in a test run (egress::allowed)
    std::env::set_var("OMNIA_TESTING", "1");
    common::fake_iptables(false);
    let app = TestApp::new("feeds-status").await;
    let feeds = app.root.join("data/feeds");
    std::fs::create_dir_all(&feeds).unwrap();
    std::fs::write(feeds.join("spamhaus_drop.txt"), fixture("spamhaus_drop")).unwrap();
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let get = |token: Option<String>| {
        let request = Request::get("/api/security/threat-intel/status");
        let request = match token {
            Some(t) => request.header("cookie", format!("omnia_session={t}")),
            None => request,
        };
        app.from(LAN_CLIENT).oneshot(request.body(Body::empty()).unwrap())
    };
    assert_eq!(get(None).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    let response = get(Some(admin)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    println!("status: {body}");
    let status = &body["threat_intel"];
    let sources = status["sources"].as_array().unwrap();
    assert_eq!(sources.len(), SOURCES.len());
    for row in sources {
        for key in ["name", "entries", "updated_at", "ok", "licence", "url"] {
            assert!(row.get(key).is_some(), "{key} missing in {row}");
        }
        assert!(row["url"].as_str().unwrap().starts_with("https://"));
    }
    let drop = sources.iter().find(|s| s["id"] == "spamhaus_drop").unwrap();
    assert_eq!((drop["entries"].as_u64(), drop["ok"].as_bool()), (Some(3), Some(true)));
    assert!(drop["updated_at"].as_str().is_some());
    let feodo = sources.iter().find(|s| s["id"] == "feodo").unwrap();
    assert_eq!((feodo["entries"].as_u64(), feodo["ok"].as_bool()), (Some(0), Some(false)));
    assert_eq!(status["total"], 3);
    assert_eq!(status["builtin"]["active"], false);
}

#[tokio::test]
async fn quarantine_rows_stay_recorded_only_without_a_firewall() {
    let _turn = FEEDS.lock().await;
    // downloads are allowed without a stored egress policy only in a test run (egress::allowed)
    std::env::set_var("OMNIA_TESTING", "1");
    common::fake_iptables(false);
    let app = TestApp::new("feeds-reapply").await;
    sqlx::query("CREATE TABLE Quarantined_Devices (mac_address TEXT PRIMARY KEY, ip_address TEXT, reason TEXT, isolated_by TEXT)").execute(&app.pool).await.unwrap();
    sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('host_firewall_mode', 'own_chain')").execute(&app.pool).await.unwrap();
    for (mac, ip) in [("AA:00:00:00:00:01", "203.0.113.9"), ("IP-198.51.100.4", "198.51.100.4"), ("AA:00:00:00:00:03", "")] {
        sqlx::query("INSERT INTO Quarantined_Devices (mac_address, ip_address) VALUES (?, ?)").bind(mac).bind(ip).execute(&app.pool).await.unwrap();
    }
    host_firewall::reapply_quarantine(&app.pool).await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let request = Request::get("/api/security/enforcement").header("cookie", format!("omnia_session={admin}")).body(Body::empty()).unwrap();
    let body = json_body(app.from(LAN_CLIENT).oneshot(request).await.unwrap()).await;
    assert_eq!(body["firewall_available"], false);
    assert_eq!(body["quarantine_reapply"]["enforcement"], "recorded_only");
    assert_eq!(body["quarantine_reapply"]["devices"], 2);
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM Quarantined_Devices").fetch_one(&app.pool).await.unwrap();
    assert_eq!(rows, 3, "the rows are kept");
}

fn table(rows: &[(&str, &str)]) -> Vec<(String, String)> {
    rows.iter().map(|(ip, mac)| (ip.to_string(), mac.to_string())).collect()
}

#[test]
fn proxy_arp_router_is_not_raised_but_a_changed_gateway_mac_is() {
    const GW: &str = "192.168.1.1";
    const ROUTER: &str = "AA:AA:AA:00:00:01";
    const EVIL: &str = "EE:EE:EE:00:00:66";
    let proxy = table(&[(GW, ROUTER), ("192.168.1.50", ROUTER), ("192.168.1.51", ROUTER), ("192.168.1.52", ROUTER)]);
    let mut pending: Option<String> = None;
    for check in 0..3 {
        match decide(GW, Some(ROUTER), pending.as_deref(), &proxy) {
            ArpDecision::ProxyArp { confirmed, ips, signature, .. } => {
                assert_eq!((confirmed, ips), (check > 0, 4));
                pending = Some(signature);
            }
            other => panic!("proxy ARP must never be raised: {other:?}"),
        }
    }
    let spoofed = table(&[(GW, EVIL), ("192.168.1.50", EVIL), ("192.168.1.51", EVIL), ("192.168.1.52", EVIL)]);
    let ArpDecision::Watch(first) = decide(GW, Some(ROUTER), pending.as_deref(), &spoofed) else { panic!("a changed gateway MAC is watched") };
    assert!(matches!(decide(GW, Some(ROUTER), Some(&first.signature), &spoofed), ArpDecision::Alarm(_)));
}
