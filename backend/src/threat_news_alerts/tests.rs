// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
use super::message::{self, Entry, Summary, MAX_LISTED};
use super::*;
use crate::iot::advice::Lang;
use std::sync::Mutex;

/// A channel that records what it would send; `ready` false means no channel is configured.
struct FakeChannel {
    ready: bool,
    fail: bool,
    sent: Mutex<Vec<Summary>>,
}

impl FakeChannel {
    fn new() -> Self {
        Self { ready: true, fail: false, sent: Mutex::new(Vec::new()) }
    }

    fn summaries(&self) -> Vec<Summary> {
        self.sent.lock().unwrap().clone()
    }
}

impl Deliver for FakeChannel {
    async fn available(&self) -> bool {
        self.ready
    }

    async fn deliver(&self, summary: &Summary) -> Vec<(&'static str, Result<(), String>)> {
        self.sent.lock().unwrap().push(summary.clone());
        vec![("fake", if self.fail { Err("down".into()) } else { Ok(()) })]
    }
}

fn item(id: i64, title: &str, exploited: bool) -> NewsItem {
    NewsItem {
        id,
        source: "cisa_kev".into(),
        country: "US".into(),
        title: title.into(),
        link: format!("https://www.cisa.gov/item/{id}"),
        published: "2026-11-05T10:00:00Z".into(),
        severity: Some("high".into()),
        summary: None,
        cves: vec![format!("CVE-2026-{id:04}")],
        products: Vec::new(),
        exploited,
    }
}

fn entry(id: i64, exploited: bool, relevant: bool, published: &str) -> Entry {
    Entry::new(id, &format!("Item {id}"), "cisa", published, "https://www.cisa.gov/x", exploited, relevant)
}

#[test]
fn only_exploited_or_relevant_items_not_sent_yet_qualify() {
    let items = vec![item(1, "exploited", true), item(2, "relevant", false), item(3, "neither", false), item(4, "already sent", true)];
    let relevant: HashSet<i64> = [2].into();
    let sent: HashSet<i64> = [4].into();
    let picked = qualifying(&items, &relevant, &sent);
    let ids: Vec<i64> = picked.iter().map(|e| e.id).collect();
    assert_eq!(ids, vec![1, 2]);
    assert!(picked[0].exploited && !picked[0].relevant);
    assert!(!picked[1].exploited && picked[1].relevant);
}

#[test]
fn titles_cannot_inject_lines_markup_or_bidi_text() {
    let e = Entry::new(1, "Fake\n[CRITICAL] admin password reset <b>now</b>\u{202E}gnp.exe", "src\r\nX", "2026-11-05", "https://a.example/x", true, false);
    assert!(!e.title.contains('\n') && !e.title.contains('\u{202E}'), "{}", e.title);
    assert_eq!(e.source, "src X");
    let text = message::channel_message(&Summary::new(vec![e.clone()]), "now", Lang::En);
    // one item: one line plus its link line
    assert_eq!(text.details.lines().count(), 2, "{}", text.details);
    let html = message::email_html(&Summary::new(vec![e]), Lang::En);
    assert!(!html.contains("<b>now</b>") && html.contains("&lt;b&gt;now&lt;/b&gt;"), "{html}");
}

#[test]
fn only_https_links_are_kept_and_escaped_in_the_mail() {
    for bad in ["javascript:alert(1)", "http://plain.example/x", "https://a.example/\"><script>", "data:text/html,x"] {
        let e = Entry::new(1, "t", "s", "d", bad, true, false);
        if bad.starts_with("https://") {
            let html = message::email_html(&Summary::new(vec![e]), Lang::En);
            assert!(!html.contains("\"><script>") && html.contains("&quot;&gt;&lt;script&gt;"), "{html}");
        } else {
            assert!(e.link.is_empty(), "{bad}");
        }
    }
    let long = format!("https://a.example/{}", "x".repeat(600));
    assert!(Entry::new(1, "t", "s", "d", &long, true, false).link.is_empty());
}

#[test]
fn long_titles_are_cut() {
    let e = Entry::new(1, &"é".repeat(1000), "s", "d", "", true, false);
    assert_eq!(e.title.chars().count(), 200);
    assert!(e.title.ends_with('…'));
}

#[test]
fn summary_lists_the_most_urgent_first_and_counts_the_rest() {
    let mut entries: Vec<Entry> = (1..=40).map(|i| entry(i, false, true, "2026-11-01")).collect();
    entries.push(entry(100, true, false, "2026-11-02"));
    entries.push(entry(101, true, true, "2026-11-01"));
    let summary = Summary::new(entries);
    assert_eq!(summary.total, 42);
    assert_eq!(summary.entries.len(), MAX_LISTED);
    assert_eq!(summary.entries[0].id, 101);
    assert_eq!(summary.entries[1].id, 100);
    let text = message::channel_message(&summary, "now", Lang::En);
    assert_eq!(text.severity, "CRITICAL");
    assert_eq!(text.event, "THREAT_NEWS");
    assert!(text.details.ends_with("... and 17 more in Omnia > Threat center."), "{}", text.details);
    assert!(text.title.contains("42 item(s)"));
    // the subject is fixed text and a number only
    assert_eq!(message::email_subject(&summary, Lang::En), "[CRITICAL] Omnia threat news: 42 item(s) exploited or touching your devices");
    let only_relevant = Summary::new(vec![entry(1, false, true, "d")]);
    assert_eq!(message::channel_message(&only_relevant, "now", Lang::En).severity, "HIGH");
}

#[test]
fn fixed_texts_follow_the_language_and_stay_escaped() {
    let mut entries: Vec<Entry> = (1..=30).map(|i| entry(i, true, true, "2026-11-01")).collect();
    entries.push(Entry::new(99, "<b>x</b>", "s", "d", "", true, false));
    let summary = Summary::new(entries);
    for lang in [Lang::It, Lang::De, Lang::En, Lang::Fr, Lang::Es] {
        let w = message::words(lang);
        assert!([w.exploited, w.yours, w.title, w.more, w.intro, w.footer].iter().all(|t| !t.trim().is_empty()), "{lang:?}");
        assert!(w.title.contains("{n}") && w.more.contains("{n}"), "{lang:?}");
        let text = message::channel_message(&summary, "now", lang);
        assert!(text.title.contains("31") && text.details.contains('6') && !text.details.contains("{n}"), "{lang:?}");
        let html = message::email_html(&summary, lang);
        assert!(!html.contains("<b>x</b>") && !html.contains("{n}"), "{lang:?}");
    }
    let it = message::channel_message(&summary, "now", Lang::It);
    let en = message::channel_message(&summary, "now", Lang::En);
    assert_ne!(it.title, en.title);
    assert!(it.details.contains("[SFRUTTATA] [TUOI DISPOSITIVI]") && it.details.contains("Centro minacce"), "{}", it.details);
    assert_ne!(message::email_subject(&summary, Lang::It), message::email_subject(&summary, Lang::En));
}

#[test]
fn settings_parse_and_defaults() {
    let current = AlertSettings::default();
    assert_eq!(current.mode, Mode::Off);
    assert_eq!(AlertSettings::parse(&json!({"mode": "daily", "daily_hour": 6}), current), Ok(AlertSettings { mode: Mode::Daily, daily_hour: 6 }));
    assert_eq!(AlertSettings::parse(&json!({"mode": "immediate"}), AlertSettings { mode: Mode::Off, daily_hour: 21 }).unwrap().daily_hour, 21);
    for bad in [json!({}), json!({"mode": "hourly"}), json!({"mode": "daily", "daily_hour": 24}), json!({"mode": "daily", "daily_hour": "7"}), json!([1])] {
        assert!(AlertSettings::parse(&bad, current).is_err(), "{bad}");
    }
}

// ---------- the job against a database ----------

async fn pool() -> SqlitePool {
    let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
    sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT)").execute(&pool).await.unwrap();
    crate::threat_news::relevance::ensure_tables(&pool).await.unwrap();
    pool
}

/// Stores an item as agent A's import does (the id comes from the table); returns its id.
async fn insert(pool: &SqlitePool, item: &NewsItem) -> i64 {
    let id = sqlx::query(
        "INSERT INTO threat_news_items (source, external_id, country, title, link, published, cves, products, exploited, imported_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&item.source)
    .bind(format!("{}-{}", item.title, item.published))
    .bind(&item.country)
    .bind(&item.title)
    .bind(&item.link)
    .bind(&item.published)
    .bind(item.cves.join(","))
    .bind(item.products.join("\n"))
    .bind(item.exploited)
    .bind(&item.published)
    .execute(pool)
    .await
    .unwrap()
    .last_insert_rowid();
    for cve in &item.cves {
        sqlx::query("INSERT INTO threat_news_cves (item_id, cve) VALUES (?, ?)").bind(id).bind(cve).execute(pool).await.unwrap();
    }
    id
}

fn audit() -> (AuditLog, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("omnia-tn-alerts-{}-{}", std::process::id(), rand_suffix()));
    (AuditLog::new(&dir), dir)
}

fn rand_suffix() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::SeqCst)
}

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-06T09:00:00Z").unwrap().with_timezone(&Utc)
}

fn local(day: &str, hour: u32) -> NaiveDateTime {
    NaiveDate::parse_from_str(day, DATE_FORMAT).unwrap().and_hms_opt(hour, 0, 0).unwrap()
}

#[tokio::test]
async fn each_item_is_sent_once_and_audited_by_id() {
    let pool = pool().await;
    let (audit, dir) = audit();
    insert(&pool, &item(0, "Exploited <script>", true)).await;
    insert(&pool, &item(0, "Not exploited, not relevant", false)).await;
    let fake = FakeChannel::new();
    assert_eq!(run_once(&pool, &audit, false, &fake, now()).await, Ok(1));
    assert_eq!(run_once(&pool, &audit, false, &fake, now()).await, Ok(0), "the same item is not sent twice");
    let sent = fake.summaries();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].entries[0].title, "Exploited <script>");
    let log = std::fs::read_to_string(dir.join("logs/security_audit.log")).unwrap();
    let id = sent[0].entries[0].id;
    assert!(log.contains(&format!("[THREAT_NEWS_ALERT_SENT] IP=system | items={id} channels=fake:sent")), "{log}");
    assert!(!log.contains("script"), "titles stay out of the audit log: {log}");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn quiet_when_nothing_qualifies_or_no_channel_is_ready() {
    let pool = pool().await;
    let (audit, dir) = audit();
    insert(&pool, &item(0, "Not exploited, not relevant", false)).await;
    let fake = FakeChannel::new();
    assert_eq!(run_once(&pool, &audit, false, &fake, now()).await, Ok(0));
    assert!(fake.summaries().is_empty());
    // an exploited item while no channel is ready: not sent and not claimed, it waits
    insert(&pool, &item(0, "Exploited", true)).await;
    let none = FakeChannel { ready: false, ..FakeChannel::new() };
    assert_eq!(run_once(&pool, &audit, false, &none, now()).await, Ok(0));
    assert!(none.summaries().is_empty());
    assert_eq!(run_once(&pool, &audit, false, &fake, now()).await, Ok(1));
    assert!(!dir.join("logs/security_audit.log").exists() || std::fs::read_to_string(dir.join("logs/security_audit.log")).unwrap().lines().count() == 1);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_failed_delivery_is_not_repeated() {
    let pool = pool().await;
    let (audit, dir) = audit();
    insert(&pool, &item(0, "Exploited", true)).await;
    let broken = FakeChannel { fail: true, ..FakeChannel::new() };
    assert_eq!(run_once(&pool, &audit, false, &broken, now()).await, Ok(1));
    assert_eq!(run_once(&pool, &audit, false, &broken, now()).await, Ok(0));
    assert_eq!(broken.summaries().len(), 1);
    let log = std::fs::read_to_string(dir.join("logs/security_audit.log")).unwrap();
    assert!(log.contains("channels=fake:failed"), "{log}");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn old_items_are_not_news() {
    let pool = pool().await;
    let (audit, dir) = audit();
    let old = NewsItem { published: "2026-10-01T10:00:00Z".into(), ..item(0, "Old", true) };
    insert(&pool, &old).await;
    let fake = FakeChannel::new();
    assert_eq!(run_once(&pool, &audit, false, &fake, now()).await, Ok(0));
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn modes_off_immediate_and_daily() {
    let pool = pool().await;
    let (audit, dir) = audit();
    let fake = FakeChannel::new();
    insert(&pool, &item(0, "First", true)).await;
    // off (the default): nothing
    assert_eq!(tick(&pool, &audit, false, &fake, local("2026-11-06", 9), now()).await, Ok(0));
    // daily at 8: not before the hour, once on the day, quiet the rest of the day
    AlertSettings { mode: Mode::Daily, daily_hour: 8 }.save(&pool).await.unwrap();
    assert_eq!(tick(&pool, &audit, false, &fake, local("2026-11-06", 7), now()).await, Ok(0));
    assert_eq!(tick(&pool, &audit, false, &fake, local("2026-11-06", 8), now()).await, Ok(1));
    insert(&pool, &item(0, "Second", true)).await;
    assert_eq!(tick(&pool, &audit, false, &fake, local("2026-11-06", 12), now()).await, Ok(0), "one summary per day");
    assert_eq!(tick(&pool, &audit, false, &fake, local("2026-11-07", 8), now()).await, Ok(1));
    // immediate: every tick with something new
    AlertSettings { mode: Mode::Immediate, daily_hour: 8 }.save(&pool).await.unwrap();
    insert(&pool, &item(0, "Third", true)).await;
    assert_eq!(tick(&pool, &audit, false, &fake, local("2026-11-07", 9), now()).await, Ok(1));
    assert_eq!(tick(&pool, &audit, false, &fake, local("2026-11-07", 9), now()).await, Ok(0));
    assert_eq!(fake.summaries().len(), 3);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn stored_settings_round_trip_and_garbage_means_off() {
    let pool = pool().await;
    assert_eq!(AlertSettings::load(&pool).await, AlertSettings::default());
    AlertSettings { mode: Mode::Daily, daily_hour: 17 }.save(&pool).await.unwrap();
    assert_eq!(AlertSettings::load(&pool).await, AlertSettings { mode: Mode::Daily, daily_hour: 17 });
    set_setting(&pool, SETTINGS_KEY, "not json").await.unwrap();
    assert_eq!(AlertSettings::load(&pool).await.mode, Mode::Off);
}

// ---------- relevance through agent B's matcher ----------

#[tokio::test]
async fn a_cve_match_qualifies_a_product_only_match_does_not() {
    let pool = pool().await;
    let (audit, dir) = audit();
    // one enrolled PC with a finding for CVE-2024-0001 and Firefox installed
    for statement in [
        "INSERT INTO endpoint_agents (id, hostname, os, token_hash, enrolled_at, last_ip) VALUES (1, 'pc-x', 'windows', 'h1', 0, '10.1.0.1')",
        "INSERT INTO vuln_assets (asset_kind, asset_id, name, checked_at) VALUES ('agent', 1, 'pc-x', 1)",
        "INSERT INTO vuln_findings (asset_kind, asset_id, cve_id, product, version, severity, kev, fixed, source, aliases, found_at) VALUES \
         ('agent', 1, 'CVE-2024-0001', 'acme tool', '1.0', 'CRITICAL', 0, '1.1', 'nvd', '', 1)",
        "INSERT INTO endpoint_software_hosts (agent_id, hostname, os_family, os_id, os_version, items, received_at) VALUES (1, 'pc-x', 'windows', '', '', 1, 1)",
        "INSERT INTO endpoint_software (agent_id, name, version, publisher, kind) VALUES (1, 'Mozilla Firefox (x64 en-US)', '118.0.1', 'Mozilla', 'app')",
    ] {
        sqlx::query(statement).execute(&pool).await.unwrap_or_else(|e| panic!("{statement}: {e}"));
    }
    let acme = NewsItem { cves: vec!["CVE-2024-0001".into()], ..item(1, "Acme tool flaw", false) };
    let cve_item = insert(&pool, &acme).await;
    let firefox = NewsItem { cves: Vec::new(), products: vec!["cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*".into()], ..item(2, "Firefox advisory", false) };
    let product_item = insert(&pool, &firefox).await;
    // the matcher sees both items, by different ways
    let all = crate::threat_news::relevance::touching(&pool, false, &[cve_item, product_item]).await.unwrap();
    assert_eq!(all, [cve_item, product_item].into(), "both touch the PC");
    let fake = FakeChannel::new();
    assert_eq!(run_once(&pool, &audit, false, &fake, now()).await, Ok(1));
    let sent = fake.summaries();
    assert_eq!(sent[0].ids(), vec![cve_item]);
    assert!(sent[0].entries[0].relevant && !sent[0].entries[0].exploited);
    let _ = std::fs::remove_dir_all(dir);
}

// ---------- the settings routes ----------

async fn route_ctx() -> AppContext {
    let root = std::env::temp_dir().join(format!("omnia-tn-alert-routes-{}-{}", std::process::id(), rand_suffix()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("data")).unwrap();
    let settings = crate::config::Settings {
        project_root: root.clone(),
        db_path: root.join("data/test.db"),
        agent_token: String::new(),
        cors_origins: Vec::new(),
        web_dir: root.join("frontend"),
        lite: false,
        wol_broadcast: "127.0.0.1:9".into(),
        local_console_trusted: true,
    };
    let ctx = crate::app::context(settings).await.unwrap();
    sqlx::query("CREATE TABLE IF NOT EXISTS system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&ctx.pool).await.unwrap();
    ctx
}

async fn save(ctx: &AppContext, body: &str) -> (axum::http::StatusCode, Value) {
    use axum::extract::{ConnectInfo, State};
    let peer: std::net::SocketAddr = "192.168.50.5:5000".parse().unwrap();
    let response = routes::save_settings(State(ctx.clone()), ConnectInfo(peer), axum::http::HeaderMap::new(), axum::body::Bytes::from(body.to_string())).await;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn settings_route_validates_saves_and_audits() {
    let ctx = route_ctx().await;
    let (status, shown) = save(&ctx, r#"{"mode": "daily", "daily_hour": 6}"#).await;
    assert_eq!(status, 200, "{shown}");
    assert_eq!(shown["config"], json!({"mode": "daily", "daily_hour": 6}));
    // channel states only: nothing secret, nothing configured in a fresh database
    assert_eq!(shown["channels"]["telegram"]["configured"], json!(false));
    assert!(shown["channels"]["email"].get("smtp_server").is_none());
    for bad in ["not json", r#"{"mode": "weekly"}"#, r#"{"mode": "daily", "daily_hour": 99}"#] {
        let (status, _) = save(&ctx, bad).await;
        assert_eq!(status, 400, "{bad}");
    }
    assert_eq!(AlertSettings::load(&ctx.pool).await, AlertSettings { mode: Mode::Daily, daily_hour: 6 });
    let (status, _) = save(&ctx, r#"{"mode": "off"}"#).await;
    assert_eq!(status, 200);
    let log = std::fs::read_to_string(ctx.settings.project_root.join("logs/security_audit.log")).unwrap();
    assert!(log.contains("[THREAT_NEWS_ALERT_SETTINGS] IP=192.168.50.5 | Threat news summaries set to daily (daily hour 6)"), "{log}");
    assert!(log.contains("[POLICY_CHANGED] IP=192.168.50.5 | Threat news summaries set to off"), "switching off is a policy change: {log}");
    let _ = std::fs::remove_dir_all(&ctx.settings.project_root);
}
