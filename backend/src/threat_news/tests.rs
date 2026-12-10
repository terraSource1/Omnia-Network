// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Parsing, import, retention and the routes on fixture files (backend/tests/fixtures/threat_news/);
//! never the network: downloads go through fake fetchers.

use super::import::{self, Retention};
use super::csaf;
use super::job;
use super::parse::{self, parse};
use super::sources::{self, Format, Source};
use super::{list, recent_since, NewsFilter};
use crate::context::AppContext;
use crate::paging::Page;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use tower::ServiceExt;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/threat_news").join(name)).unwrap()
}

async fn ctx(name: &str) -> AppContext {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("omnia-news-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let settings = crate::config::Settings {
        project_root: root.clone(),
        db_path: root.join("test.db"),
        agent_token: String::new(),
        cors_origins: Vec::new(),
        web_dir: root.join("frontend"),
        lite: false,
        wol_broadcast: "127.0.0.1:9".into(),
    };
    crate::app::context(settings).await.unwrap()
}

fn page() -> Page {
    Page { limit: 50, offset: 0 }
}

#[test]
fn rss_items_are_plain_text_with_safe_links() {
    let items = parse(Format::Rss, &fixture("rss.xml")).unwrap();
    assert_eq!(items.len(), 3);
    let first = &items[0];
    assert_eq!(first.external_id, "aa26-001");
    assert_eq!(first.title, "Vendor X Router bold firmware flaw (CVE-2026-1234)");
    assert_eq!(first.link, "https://www.example.org/advisories/aa26-001");
    assert_eq!(first.published, "2026-11-03T12:00:00Z");
    let summary = first.summary.as_deref().unwrap();
    assert!(!summary.contains('<') && !summary.contains("alert"), "{summary}");
    assert!(summary.contains("Patch now & check."), "{summary}");
    assert_eq!(first.cves, ["CVE-2026-1234", "CVE-2026-56789"]);
    // javascript: and plain http links are dropped, the item stays
    assert_eq!(items[1].link, "");
    assert_eq!(items[1].published, "2026-11-04T07:30:00Z");
    assert_eq!(items[1].summary.as_deref(), Some("Plain & simple"), "escaped HTML decoded to plain text");
    assert_eq!(items[2].link, "");
    assert!(items[2].published.as_str() < "2100", "a future date cannot pin the item to the top");
    assert_eq!(items[2].external_id, "Item from the future", "no guid nor safe link: the title is the id");
}

#[test]
fn rdf_and_atom_feeds_are_read() {
    let rdf = parse(Format::Rss, &fixture("rdf.xml")).unwrap();
    assert_eq!(rdf.len(), 1);
    assert_eq!(rdf[0].published, "2026-11-02T00:00:00Z");
    assert_eq!(rdf[0].cves, ["CVE-2026-4321"]);
    let atom = parse(Format::Atom, &fixture("atom.xml")).unwrap();
    assert_eq!(atom.len(), 1);
    assert_eq!(atom[0].link, "https://www.example.ca/en/alerts-advisories/av26-700", "the alternate link, not self");
    assert_eq!(atom[0].summary.as_deref(), Some("Vendor Z published updates for CVE-2026-9999."), "content when the summary is empty");
    assert_eq!(atom[0].cves, ["CVE-2026-9999"]);
}

#[test]
fn json_sources_are_read() {
    let euvd = parse(Format::EuvdJson, &fixture("euvd.json")).unwrap();
    assert_eq!(euvd.len(), 1, "a record without an EUVD id is skipped");
    assert_eq!(euvd[0].title, "EUVD-2026-117822 (CVE-2026-111495)");
    assert_eq!(euvd[0].severity.as_deref(), Some("critical"));
    assert_eq!(euvd[0].published, "2026-11-05T21:59:47Z");
    assert_eq!(euvd[0].link, "https://euvd.enisa.europa.eu/vulnerability/EUVD-2026-117822");
    assert_eq!(euvd[0].products, ["tpc software:matchpoint"]);
    assert_eq!(euvd[0].summary.as_deref(), Some("Credentials embedded in the MatchPoint APK."));
    let gh = parse(Format::GithubJson, &fixture("github.json")).unwrap();
    assert_eq!(gh[0].severity.as_deref(), Some("medium"));
    assert_eq!(gh[0].cves, ["CVE-2026-2222"]);
    assert_eq!(gh[0].products, ["npm:example-lib"]);
}

#[test]
fn hostile_or_wrong_answers_are_refused() {
    for name in ["xxe.xml", "billion_laughs.xml"] {
        let err = parse(Format::Rss, &fixture(name)).unwrap_err();
        assert!(err.contains("DTD"), "{name}: {err}");
    }
    assert!(parse(Format::Rss, &fixture("html_answer.html")).unwrap_err().contains("HTML"));
    assert!(parse(Format::Rss, b"").is_err());
    assert!(parse(Format::Rss, b"<root><item><title>x</title></item></root>").unwrap_err().contains("not a feed"));
    assert!(parse(Format::Rss, b"<rss><channel></channel></rss>").unwrap_err().contains("no items"));
    assert!(parse(Format::Rss, b"<rss><channel><item><title>x</title></channel></rss>").is_err(), "broken XML");
    assert!(parse(Format::EuvdJson, b"{\"error\": 1}").is_err());
    assert!(parse(Format::Rss, &[0xff, 0xfe, 0x00]).is_err());
    let deep = format!("<rss>{}{}</rss>", "<a>".repeat(100), "</a>".repeat(100));
    assert!(parse(Format::Rss, deep.as_bytes()).unwrap_err().contains("deep"));
}

#[test]
fn item_count_and_lengths_are_capped() {
    let long = "A".repeat(10_000);
    let mut body = String::from("<rss><channel>");
    for i in 0..(parse::MAX_ITEMS + 20) {
        body.push_str(&format!("<item><title>{long}</title><guid>{i}</guid><description>{long}</description></item>"));
    }
    body.push_str("</channel></rss>");
    let items = parse(Format::Rss, body.as_bytes()).unwrap();
    assert_eq!(items.len(), parse::MAX_ITEMS);
    assert_eq!(items[0].title.chars().count(), parse::TITLE_CHARS);
    assert_eq!(items[0].summary.as_ref().unwrap().chars().count(), parse::SUMMARY_CHARS);
}

#[test]
fn text_helpers() {
    assert_eq!(parse::plain_text("a <b>b</b>\n\t c &lt;script&gt; &#65;&#x42; &bogus;", 100), "a b c <script> AB &bogus;");
    assert_eq!(parse::plain_text("x\u{202e}y <!-- hidden --> z", 100), "xy z");
    assert_eq!(parse::safe_link("HTTPS://Example.org/a b"), "", "spaces are not encoded into a link");
    assert_eq!(parse::safe_link("https://user:pw@example.org/"), "");
    assert_eq!(parse::safe_link(" https://example.org/x?y=1 "), "https://example.org/x?y=1");
    let mut cves = Vec::new();
    parse::find_cves("XCVE-2026-1111 CVE-2026-12 cve-2026-0001234 CVE-2026-1111a", &mut cves);
    assert_eq!(cves, ["CVE-2026-0001234"]);
    assert_eq!(parse::normalize_date("not a date"), "");
}

#[test]
fn sources_that_answer_are_on_by_default_and_urls_are_fixed_https() {
    let on: Vec<&str> = sources::SOURCES.iter().filter(|s| s.default_on).map(|s| s.id).collect();
    assert_eq!(on, ["cisa_kev", "cisa_csaf", "ncsc_uk", "bsi_certbund", "csirt_it", "cert_eu", "jpcert", "cccs", "euvd", "github_advisories", "sans_isc"]);
    for s in sources::SOURCES {
        assert!(s.url.starts_with("https://"), "{}", s.id);
        assert!(!s.licence.is_empty() && s.licence_url.starts_with("https://"), "{}", s.id);
        assert!(s.country.len() == 2 || s.country == "INT", "{}", s.id);
    }
    for id in ["bsi_certbund", "csirt_it", "jpcert"] {
        assert!(!sources::find(id).unwrap().summary_allowed, "{id}: title and link only");
    }
    for id in ["cisa_advisories", "cisa_ics"] {
        assert!(sources::find(id).unwrap().note.is_some_and(|n| n.contains("403")), "{id}: the sources page says why it is off");
    }
}

#[test]
fn csaf_documents_become_items() {
    let ot = parse(Format::Csaf, &fixture("csaf_ot.json")).unwrap().remove(0);
    assert_eq!(ot.external_id, "ICSA-26-307-01");
    assert_eq!(ot.title, "Subnet Solutions PowerSYSTEM Center");
    assert_eq!(ot.link, "https://www.cisa.gov/news-events/ics-advisories/icsa-26-307-01", "the CISA page, not the JSON file");
    assert_eq!(ot.published, "2026-11-03T06:00:00Z");
    assert_eq!(ot.severity.as_deref(), Some("critical"), "highest score of v3 and v4");
    assert_eq!(ot.cves, ["CVE-2026-63017", "CVE-2026-63774"]);
    assert_eq!(ot.products, ["subnet solutions:powersystem center 2020", "subnet solutions:powersystem center 2024"]);
    assert_eq!(ot.summary.as_deref(), Some("Successful exploitation of these vulnerabilities could allow an attacker to execute unauthorized SQL commands."));
    let it = csaf::parse_document(&fixture("csaf_it.json")).unwrap();
    assert_eq!(it.link, "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/IT/white/2026/va-26-294-01.json", "no CISA page: the CSAF file itself");
    assert_eq!(it.severity.as_deref(), Some("high"), "a score outside 0..10 is ignored");
    assert_eq!(it.cves, ["CVE-2026-113873"]);
    assert_eq!(it.products, ["smilecdr:hapi fhir"]);
    assert!(csaf::parse_document(b"{\"document\": {\"title\": \"x\"}}").unwrap_err().contains("CSAF"));
    assert!(parse(Format::Csaf, &fixture("html_answer.html")).unwrap_err().contains("HTML"));
}

#[test]
fn csaf_change_lists_only_yield_plain_file_names() {
    let changes = csaf::parse_changes(&fixture("csaf_ot_changes.csv")).unwrap();
    assert_eq!(changes.iter().map(|c| c.path.as_str()).collect::<Vec<_>>(), ["2026/icsa-26-307-01.json", "2026/icsa-26-302-01.json"]);
    assert_eq!(csaf::parse_changes(&fixture("csaf_it_changes.csv")).unwrap()[0].changed, "2026-10-22T17:14:18Z");
    assert!(csaf::parse_changes(&fixture("html_answer.html")).is_err());
    assert!(csaf::parse_changes(b"only,garbage\n").is_err());
    let due = csaf::due_files(&changes, Some("2026-11-01T00:00:00Z"));
    assert_eq!(due.len(), 1);
    let many: Vec<csaf::Change> = (0..100).map(|i| csaf::Change { path: format!("2026/x-{i}.json"), changed: format!("2026-10-{:02}T00:00:00Z", 1 + i % 28) }).collect();
    let first_run = csaf::due_files(&many, None);
    assert_eq!(first_run.len(), csaf::MAX_FILES);
    assert!(first_run.windows(2).all(|w| w[0].changed >= w[1].changed), "newest first");
}

fn source(id: &str) -> &'static Source {
    sources::find(id).unwrap()
}

#[tokio::test]
async fn import_dedups_filters_and_keeps_title_only_where_required() {
    let ctx = ctx("import").await;
    let pool = &ctx.pool;
    let items = parse(Format::Rss, &fixture("rss.xml")).unwrap();
    let retention = Retention { max_items: 100, max_days: 36_500 };
    assert_eq!(import::store_items(pool, source("cisa_advisories"), &items, retention).await.unwrap(), 3);
    assert_eq!(import::store_items(pool, source("cisa_advisories"), &items, retention).await.unwrap(), 3, "updated in place");
    import::store_items(pool, source("bsi_certbund"), &items[..1], retention).await.unwrap();
    let all = list(pool, &NewsFilter::default(), page()).await.unwrap();
    assert_eq!(all.total, 4, "dedup on source + external id");
    let bsi = list(pool, &NewsFilter { source: Some("bsi_certbund".into()), ..Default::default() }, page()).await.unwrap();
    assert_eq!(bsi.items[0].summary, None, "title and link only");
    assert_eq!(bsi.items[0].country, "DE");
    let cisa = list(pool, &NewsFilter { source: Some("cisa_advisories".into()), since: Some("2026-11-04T00:00:00Z".into()), ..Default::default() }, page()).await.unwrap();
    assert!(cisa.items.iter().all(|i| i.published.as_str() >= "2026-11-04"));
    let paged = list(pool, &NewsFilter::default(), Page { limit: 1, offset: 1 }).await.unwrap();
    assert_eq!((paged.items.len(), paged.total), (1, 4));
    assert_eq!(recent_since(pool, "2026-11-03T00:00:00Z").await.unwrap().len(), 4);
    let item = super::get(pool, all.items[0].id).await.unwrap().unwrap();
    assert_eq!(item, all.items[0]);
}

#[tokio::test]
async fn retention_keeps_the_newest_and_the_kev_flag_follows_the_catalogue() {
    let ctx = ctx("retention").await;
    let pool = &ctx.pool;
    let mk = |i: usize, date: &str, cve: &str| parse::Parsed {
        external_id: format!("id-{i}"),
        title: format!("Item {i}"),
        published: date.into(),
        cves: if cve.is_empty() { Vec::new() } else { vec![cve.into()] },
        ..Default::default()
    };
    let recent = (chrono::Utc::now() - chrono::Duration::days(1)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let items = vec![mk(1, "2000-01-01T00:00:00Z", ""), mk(2, &recent, "CVE-2026-0001"), mk(3, &recent, "CVE-2026-0002"), mk(4, "2026-11-01T00:00:00Z", "")];
    let wide = Retention { max_items: 10, max_days: 36_500 };
    import::store_items(pool, source("ncsc_uk"), &items, wide).await.unwrap();
    let tight = Retention { max_items: 2, max_days: 30 };
    assert_eq!(import::apply_retention(pool, tight).await.unwrap(), 2);
    let left = list(pool, &NewsFilter::default(), page()).await.unwrap();
    assert_eq!(left.items.iter().map(|i| i.title.as_str()).collect::<Vec<_>>(), ["Item 3", "Item 2"]);
    let cves: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM threat_news_cves").fetch_one(pool).await.unwrap();
    assert_eq!(cves, 2, "the CVE rows of removed items go too");
    // the table is full: an older item is not imported again
    assert_eq!(import::store_items(pool, source("ncsc_uk"), &items[3..], tight).await.unwrap(), 0);

    import::mark_exploited(pool).await.unwrap();
    crate::vuln::store::ensure_tables(pool).await.unwrap();
    let kev = crate::vuln::store::KevEntry { cve_id: "CVE-2026-0002".into(), vendor_project: "Acme".into(), product: "Router".into(), vulnerability_name: "Acme <b>RCE</b>".into(), date_added: recent[..10].into(), ..Default::default() };
    crate::vuln::store::replace_kev(pool, &[kev]).await.unwrap();
    import::mark_exploited(pool).await.unwrap();
    let exploited = list(pool, &NewsFilter { exploited: Some(true), ..Default::default() }, page()).await.unwrap();
    assert_eq!(exploited.items.iter().map(|i| i.title.as_str()).collect::<Vec<_>>(), ["Item 3"]);
}

const CSAF_BASE: &str = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/";

/// The fake downloader: CSAF lists and files, the RSS fixture for any other feed.
fn fake_body(url: &str) -> Result<Vec<u8>, String> {
    let name = match url.strip_prefix(CSAF_BASE) {
        Some("IT/white/changes.csv") => "csaf_it_changes.csv",
        Some("OT/white/changes.csv") => "csaf_ot_changes.csv",
        Some("IT/white/2026/va-26-294-01.json") => "csaf_it.json",
        Some("OT/white/2026/icsa-26-307-01.json") => "csaf_ot.json",
        // a broken advisory file is skipped, the others are stored
        Some("OT/white/2026/icsa-26-302-01.json") => "html_answer.html",
        Some(other) => return Err(format!("unexpected CSAF URL {other}")),
        None => "rss.xml",
    };
    // the CSAF fixtures are dated a few days ago, so retention keeps them whenever the test runs
    let mut text = String::from_utf8(fixture(name)).unwrap();
    for (date, days) in [("2026-11-03", 3), ("2026-10-29", 8), ("2026-10-22", 15)] {
        text = text.replace(date, &(chrono::Utc::now() - chrono::Duration::days(days)).format("%Y-%m-%d").to_string());
    }
    Ok(text.into_bytes())
}

#[tokio::test]
async fn the_job_uses_fixtures_keeps_items_offline_and_shares_the_kev_download() {
    let ctx = ctx("job").await;
    let pool = &ctx.pool;
    let dir = ctx.settings.project_root.join("data").join("threat_news");
    let kev_json = json!({ "vulnerabilities": [{ "cveID": "CVE-2026-63017", "vendorProject": "Subnet Solutions", "product": "PowerSYSTEM Center",
        "vulnerabilityName": "Subnet Solutions PowerSYSTEM Center SQL injection", "dateAdded": chrono::Utc::now().format("%Y-%m-%d").to_string(), "knownRansomwareCampaignUse": "Known" }] });
    let kev_body = serde_json::to_vec(&kev_json).unwrap();
    let kev_fetch = move |_url: String, dest: PathBuf, _max: u64| {
        let body = kev_body.clone();
        async move { std::fs::write(dest, body).map_err(|e| e.to_string()) }
    };
    // the KEV catalogue follows the vulnerability lists: their Admin switch is on in this test
    crate::vuln::store::ensure_tables(pool).await.unwrap();
    sqlx::query("CREATE TABLE IF NOT EXISTS system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(pool).await.unwrap();
    crate::vuln::store::set_setting(pool, crate::vuln::ENABLED_KEY, "1").await.unwrap();
    // this test follows the two CISA sources: the other sources on by default are switched off here
    for id in ["ncsc_uk", "bsi_certbund", "csirt_it", "cert_eu", "jpcert", "cccs", "euvd", "github_advisories", "sans_isc"] {
        import::set_enabled(pool, source(id), false).await.unwrap();
    }
    // KEV through the vulnerability database and CISA's CSAF advisories
    let fetched = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let log = fetched.clone();
    let fetch = move |_s: &'static Source, url: String| {
        log.lock().unwrap().push(url.clone());
        let body = fake_body(&url);
        async move { body }
    };
    let tried = job::refresh_due(pool, false, &dir, false, fetch.clone(), kev_fetch.clone()).await.unwrap();
    let outcome: std::collections::HashMap<_, _> = tried.into_iter().collect();
    assert_eq!(outcome.len(), 2, "{outcome:?}");
    assert!(outcome["cisa_kev"].is_ok(), "{:?}", outcome["cisa_kev"]);
    assert_eq!(outcome["cisa_csaf"], Ok(2));
    let urls = fetched.lock().unwrap().clone();
    assert_eq!(urls.len(), 5, "{urls:?}");
    assert!(urls.iter().all(|u| u.starts_with(CSAF_BASE) && !u.contains("..") && !u.contains("evil")), "{urls:?}");
    let kev_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vuln_kev").fetch_one(pool).await.unwrap();
    assert_eq!(kev_rows, 1, "the KEV catalogue went to the vulnerability database");
    assert!(!dir.join("kev.download").exists(), "the download is deleted");
    let kev_items = list(pool, &NewsFilter { source: Some("cisa_kev".into()), ..Default::default() }, page()).await.unwrap();
    assert_eq!(kev_items.items[0].title, "CVE-2026-63017: Subnet Solutions PowerSYSTEM Center SQL injection");
    assert!(kev_items.items[0].exploited);
    assert_eq!(kev_items.items[0].link, "https://nvd.nist.gov/vuln/detail/CVE-2026-63017");
    let exploited = list(pool, &NewsFilter { source: Some("cisa_csaf".into()), exploited: Some(true), ..Default::default() }, page()).await.unwrap();
    assert_eq!(exploited.items.iter().map(|i| i.title.as_str()).collect::<Vec<_>>(), ["Subnet Solutions PowerSYSTEM Center"], "an advisory naming a KEV CVE is flagged");

    // nothing is due again
    let none = job::refresh_due(pool, false, &dir, false, fetch.clone(), kev_fetch.clone()).await.unwrap();
    assert!(none.is_empty(), "{none:?}");
    // an opt-in RSS source once enabled
    import::set_enabled(pool, source("cisa_advisories"), true).await.unwrap();
    let rss = job::refresh_due(pool, false, &dir, false, fetch.clone(), kev_fetch.clone()).await.unwrap();
    assert_eq!(rss.iter().map(|(id, o)| (*id, o.is_ok())).collect::<Vec<_>>(), [("cisa_advisories", true)]);
    let stored = list(pool, &NewsFilter::default(), page()).await.unwrap().total;
    assert!(stored >= 3);

    // offline: the stored items and the last good update stay
    let offline_fetch = |_s: &'static Source, _url: String| async { Err::<Vec<u8>, _>("offline".to_string()) };
    sqlx::query("UPDATE threat_news_sources SET last_ok = '2000-01-01T00:00:00Z', last_attempt = '2000-01-01T00:00:00Z'").execute(pool).await.unwrap();
    let offline = job::refresh_due(pool, false, &dir, false, offline_fetch, kev_fetch.clone()).await.unwrap();
    assert!(offline.iter().filter(|(id, _)| *id != "cisa_kev").all(|(_, o)| o.is_err()));
    let states = import::states(pool).await.unwrap();
    let csaf_state = states.iter().find(|s| s.id == "cisa_csaf").unwrap();
    assert_eq!((csaf_state.last_ok.as_deref(), csaf_state.last_error.as_deref()), (Some("2000-01-01T00:00:00Z"), Some("offline")));
    assert_eq!(list(pool, &NewsFilter::default(), page()).await.unwrap().total, stored, "stored items kept");
    // a failed source waits an hour; a manual refresh waits the short gap
    assert!(job::refresh_due(pool, false, &dir, false, offline_fetch, kev_fetch.clone()).await.unwrap().is_empty());
    assert!(job::refresh_due(pool, false, &dir, true, offline_fetch, kev_fetch).await.unwrap().is_empty());

    // a disabled source is not downloaded
    import::set_enabled(pool, source("cisa_csaf"), false).await.unwrap();
    assert!(!import::states(pool).await.unwrap().iter().find(|s| s.id == "cisa_csaf").unwrap().enabled);
    let now = chrono::Utc::now();
    let st = |enabled, last_ok: Option<&str>| import::SourceState { id: "x".into(), enabled, last_ok: last_ok.map(Into::into), ..Default::default() };
    assert!(!job::is_due(source("ncsc_uk"), &st(false, None), now, true));
    assert!(job::is_due(source("ncsc_uk"), &st(true, None), now, false));
    assert!(!job::is_due(source("ncsc_uk"), &st(true, Some(&now.to_rfc3339())), now, false));
}

async fn body_json(r: axum::response::Response) -> Value {
    serde_json::from_slice(&axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap()).unwrap()
}

fn request(method: &str, uri: &str, body: &str) -> Request<Body> {
    let mut req = Request::builder().method(method).uri(uri).header("content-type", "application/json").body(Body::from(body.to_string())).unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))));
    req
}

#[tokio::test]
async fn routes_filter_page_and_switch_sources() {
    use axum::routing::{get, post, put};
    let ctx = ctx("routes").await;
    let items = parse(Format::Rss, &fixture("rss.xml")).unwrap();
    import::store_items(&ctx.pool, source("cisa_advisories"), &items, Retention { max_items: 100, max_days: 36_500 }).await.unwrap();
    let app = axum::Router::new()
        .route("/api/threat-news", get(super::routes::list_items))
        .route("/api/threat-news/sources", get(super::routes::list_sources))
        .route("/api/threat-news/sources/:id", put(super::routes::put_source))
        .route("/api/threat-news/refresh", post(super::routes::refresh_now))
        .with_state(ctx.clone());
    let r = app.clone().oneshot(request("GET", "/api/threat-news?limit=2&country=us", "")).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v = body_json(r).await;
    assert_eq!((v["total"].as_i64(), v["items"].as_array().unwrap().len()), (Some(3), 2));
    assert_eq!(v["items"][0]["source_name"], "CISA Cybersecurity Advisories");
    for bad in ["source=nope", "severity=urgent", "since=yesterday", "exploited=maybe", "limit=0", "limit=201", "country=ZZ"] {
        let r = app.clone().oneshot(request("GET", &format!("/api/threat-news?{bad}"), "")).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
    let r = app.clone().oneshot(request("GET", "/api/threat-news/sources", "")).await.unwrap();
    let v = body_json(r).await;
    let ncsc = v["sources"].as_array().unwrap().iter().find(|s| s["id"] == "ncsc_uk").unwrap().clone();
    assert_eq!((ncsc["enabled"].clone(), ncsc["default_on"].clone()), (json!(true), json!(true)));
    assert!(ncsc["licence"].as_str().unwrap().contains("Open Government Licence"));
    let acsc = v["sources"].as_array().unwrap().iter().find(|s| s["id"] == "acsc").unwrap().clone();
    assert_eq!((acsc["enabled"].clone(), acsc["default_on"].clone()), (json!(false), json!(false)));
    let r = app.clone().oneshot(request("PUT", "/api/threat-news/sources/acsc", r#"{"enabled": true}"#)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(import::states(&ctx.pool).await.unwrap().iter().find(|s| s.id == "acsc").unwrap().enabled);
    let r = app.clone().oneshot(request("PUT", "/api/threat-news/sources/ncsc_uk", r#"{"enabled": false}"#)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(!import::states(&ctx.pool).await.unwrap().iter().find(|s| s.id == "ncsc_uk").unwrap().enabled);
    let r = app.clone().oneshot(request("PUT", "/api/threat-news/sources/ncsc_uk", r#"{"enabled": "yes"}"#)).await.unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = app.clone().oneshot(request("PUT", "/api/threat-news/sources/evil", r#"{"enabled": true}"#)).await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    // test runs never download
    let r = app.clone().oneshot(request("POST", "/api/threat-news/refresh", "")).await.unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
}
