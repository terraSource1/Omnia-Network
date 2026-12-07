// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
use super::*;

#[test]
fn entries_are_validated_and_normalised() {
    assert_eq!(parse_entry("10.20.30.40/16"), Ok("10.20.0.0/16".into()));
    assert_eq!(parse_entry(" 192.168.5.7 "), Ok("192.168.5.7/32".into()));
    assert_eq!(parse_entry("172.16.0.0/12"), Ok("172.16.0.0/12".into()));
    for bad in ["", "10.0.0.0/7", "10.0.0.0/33", "10.0.0.0/", "10.0.0.0/+8", "300.1.1.1/24", "fe80::1/64", "10.0.0/24", "x/24", "10.0.0.0/24/1"] {
        assert!(parse_entry(bad).is_err(), "{bad}");
    }
}

fn row(network: &str, kind: &str, gentle: bool) -> Value {
    json!({ "network": network, "kind": kind, "gentle_identification": gentle })
}

#[test]
fn rows_carry_a_kind_and_the_gentle_switch_only_for_medical() {
    let rows = parse_rows(&[row("10.20.30.40/16", "medical", true), row("172.16.5.0/24", "industrial", false), json!("192.0.2.9")]).unwrap();
    assert_eq!(
        rows,
        vec![
            Range { network: "10.20.0.0/16".into(), kind: Kind::Medical, gentle_identification: true },
            Range { network: "172.16.5.0/24".into(), kind: Kind::Industrial, gentle_identification: false },
            Range { network: "192.0.2.9/32".into(), kind: Kind::Medical, gentle_identification: false },
        ]
    );
    let code = |rows: &[Value]| parse_rows(rows).err().map(|r| r.code);
    assert_eq!(code(&[row("172.16.5.0/24", "industrial", true)]), Some("gentle_not_allowed"));
    assert_eq!(code(&[row("10.0.0.0/24", "office", false)]), Some("invalid_kind"));
    assert_eq!(code(&[row("10.0.0.0/7", "medical", false)]), Some("invalid_cidr"));
    assert_eq!(code(&[json!({ "kind": "medical" })]), Some("invalid_input"));
    assert_eq!(code(&[json!(42)]), Some("invalid_input"));
    assert_eq!(code(&[row("10.0.0.0/24", "medical", false), row("10.0.0.9/24", "industrial", false)]), Some("duplicate_network"));
    // the same network twice with the same kind collapses
    let same = parse_rows(&[row("10.0.0.1/24", "medical", false), row("10.0.0.0/24", "medical", true)]).unwrap();
    assert_eq!(same, vec![Range { network: "10.0.0.0/24".into(), kind: Kind::Medical, gentle_identification: true }]);
    let many: Vec<Value> = (0..65).map(|i| row(&format!("10.{i}.0.0/16"), "industrial", false)).collect();
    assert_eq!(code(&many), Some("too_many"));
    assert_eq!(parse_rows(&many[..64]).map(|l| l.len()), Ok(64));
}

#[test]
fn the_gates_match_both_kinds_and_only_the_ranges() {
    let nets = SensitiveNets::from_ranges(&[
        Range { network: "10.20.0.0/16".into(), kind: Kind::Medical, gentle_identification: true },
        Range { network: "192.168.1.50/32".into(), kind: Kind::Medical, gentle_identification: false },
        Range { network: "172.16.0.0/24".into(), kind: Kind::Industrial, gentle_identification: false },
        // gentle identification inside an overlapping industrial range is never allowed
        Range { network: "10.20.9.0/24".into(), kind: Kind::Industrial, gentle_identification: true },
        Range { network: "garbage".into(), kind: Kind::Medical, gentle_identification: true },
    ]);
    assert!(nets.contains("10.20.0.1") && nets.contains("10.20.255.254") && nets.contains("172.16.0.200"));
    assert!(!nets.contains("10.21.0.1") && !nets.contains("172.16.1.1"));
    assert!(nets.contains("192.168.1.50") && !nets.contains("192.168.1.51"));
    assert!(!nets.contains("") && !nets.contains("N/D") && !nets.contains("10.20.0"));
    assert!(nets.is_industrial("172.16.0.7") && !nets.is_industrial("10.20.1.1") && !nets.is_medical("172.16.0.7"));
    assert!(nets.gentle_identification("10.20.1.1"));
    assert!(!nets.gentle_identification("10.20.9.1"), "never inside an industrial range");
    assert!(!nets.gentle_identification("192.168.1.50"), "off unless switched on");
    assert!(!nets.gentle_identification("172.16.0.7"));
    assert!(!SensitiveNets::default().contains("10.20.0.1"));
    let (plain, sensitive) = nets.split(["10.20.1.1".to_string(), "10.0.0.1".into(), "172.16.0.3".into()]);
    assert_eq!(plain, ["10.0.0.1"]);
    assert_eq!(sensitive, ["10.20.1.1", "172.16.0.3"]);
    let industrial = SensitiveNets::of(Kind::Industrial, &["198.51.100.0/24"]);
    assert!(industrial.contains("198.51.100.4") && industrial.is_industrial("198.51.100.4") && !industrial.any_gentle());
}

async fn settings_pool() -> sqlx::SqlitePool {
    let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
    sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT)").execute(&pool).await.unwrap();
    pool
}

async fn put_setting(pool: &sqlx::SqlitePool, key: &str, value: &str) {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?)").bind(key).bind(value).execute(pool).await.unwrap();
}

#[tokio::test]
async fn the_medical_list_of_19b_is_migrated_once() {
    let pool = settings_pool().await;
    assert_eq!(migrate(&pool).await, 0, "nothing to move");
    put_setting(&pool, LEGACY_SETTING_KEY, r#"["10.20.0.0/16","bad","192.0.2.5/32","10.20.0.0/16"]"#).await;
    // read before the migration too
    assert!(is_sensitive_ip(&pool, "10.20.3.4").await && !is_industrial_ip(&pool, "10.20.3.4").await);
    assert_eq!(migrate(&pool).await, 2);
    let rows = stored(&pool).await;
    assert_eq!(rows.iter().map(|r| (r.network.as_str(), r.kind, r.gentle_identification)).collect::<Vec<_>>(), [("10.20.0.0/16", Kind::Medical, false), ("192.0.2.5/32", Kind::Medical, false)]);
    assert!(setting(&pool, LEGACY_SETTING_KEY).await.is_none(), "the old key is gone");
    assert_eq!(migrate(&pool).await, 0, "a second start moves nothing");
    assert_eq!(stored(&pool).await, rows);

    // a list saved meanwhile wins over a stale old key
    put_setting(&pool, LEGACY_SETTING_KEY, r#"["203.0.113.0/24"]"#).await;
    assert_eq!(migrate(&pool).await, 0);
    assert_eq!(stored(&pool).await, rows);
    assert!(!is_sensitive_ip(&pool, "203.0.113.1").await);
}

#[tokio::test]
async fn sensitive_hosts_are_probed_one_at_a_time_with_a_gap() {
    assert!(HOST_GAP >= Duration::from_millis(200));
    let gap = Duration::from_millis(30);
    let started = std::time::Instant::now();
    let ips: Vec<String> = (1..=4).map(|i| format!("10.20.0.{i}")).collect();
    let running = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let times = one_at_a_time(&ips, gap, |ip| {
        let running = running.clone();
        async move {
            assert_eq!(running.fetch_add(1, std::sync::atomic::Ordering::SeqCst), 0, "never two at once");
            tokio::time::sleep(Duration::from_millis(5)).await;
            running.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            (ip, started.elapsed())
        }
    })
    .await;
    assert_eq!(times.iter().map(|(ip, _)| ip.as_str()).collect::<Vec<_>>(), ["10.20.0.1", "10.20.0.2", "10.20.0.3", "10.20.0.4"]);
    for pair in times.windows(2) {
        assert!(pair[1].1 - pair[0].1 >= gap, "the gap between hosts");
    }
}
