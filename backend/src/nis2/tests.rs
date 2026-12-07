// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Profiles from the committed data, deadline arithmetic, validation, storage with history,
//! reminders sent once, and the routes end to end.

use super::countries::{self, Profile};
use super::store::{self, IncidentFields};
use super::{deadlines, input, reminders, routes};
use crate::context::AppContext;
use crate::iot::advice::Lang;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use serde_json::{json, Value};
use std::net::SocketAddr;

const HOUR: f64 = 3600.0;
/// 2026-01-31 10:00:00 UTC
const JAN31: f64 = 1_769_853_600.0;

fn rules_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("rules/nis2_countries")
}

fn profile(code: &str) -> Profile {
    countries::load(&rules_dir(), code).unwrap_or_else(|| panic!("profile {code} not usable"))
}

async fn ctx(name: &str) -> AppContext {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("omnia-nis2-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("data")).unwrap();
    let rules = countries::dir(&root);
    std::fs::create_dir_all(&rules).unwrap();
    for code in ["IT", "DE"] {
        std::fs::copy(rules_dir().join(format!("{code}.json")), rules.join(format!("{code}.json"))).unwrap();
    }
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
    crate::app::context(settings).await.unwrap()
}

fn fields(country: &str, confirmed_at: Option<f64>) -> IncidentFields {
    IncidentFields {
        title: "Ransomware on file server".into(),
        description: String::new(),
        country: country.into(),
        severity: "high".into(),
        detected_at: JAN31 - HOUR,
        confirmed_at,
        threat_ids: vec![3, 7],
    }
}

#[test]
fn committed_profiles_are_usable_and_cite_official_sources() {
    let all = countries::load_all(&rules_dir());
    let codes: Vec<&str> = all.iter().map(|p| p.country.as_str()).collect();
    assert_eq!(codes, ["DE", "IT"]);
    for p in &all {
        assert!(p.sources.iter().all(|s| s.url.starts_with("https://")), "{}", p.country);
        assert!(p.sources.iter().any(|s| s.url.contains("eur-lex.europa.eu")), "{}", p.country);
        assert_eq!(p.stage("early_warning").unwrap().deadline_hours, Some(24));
        assert_eq!(p.stage("notification").unwrap().deadline_hours, Some(72));
        let final_report = p.stage("final_report").unwrap();
        assert_eq!((final_report.deadline_months, final_report.from.as_str()), (Some(1), "notification_sent"));
        assert!(!p.checked_at.is_empty());
    }
    assert!(profile("IT").sources.iter().any(|s| s.url.contains("normattiva.it") || s.url.contains("acn.gov.it")));
    assert!(profile("DE").sources.iter().any(|s| s.url.contains("bsi.bund.de")));
}

#[test]
fn bad_profiles_and_codes_are_refused() {
    assert!(countries::parse("IT", "{}").is_none());
    let text = std::fs::read_to_string(rules_dir().join("IT.json")).unwrap();
    assert!(countries::parse("DE", &text).is_none(), "file name must match the country");
    let broken = text.replace("\"deadline_hours\": 24", "\"deadline_hours\": 24, \"deadline_months\": 1");
    assert!(countries::parse("IT", &broken).is_none(), "a stage needs exactly one deadline");
    assert!(countries::load(&rules_dir(), "../IT").is_none());
    assert!(countries::load(&rules_dir(), "it").is_none());
    assert!(countries::load(&rules_dir(), "FR").is_none());
}

fn incident(confirmed_at: Option<f64>) -> store::Incident {
    store::Incident {
        id: 1,
        title: "t".into(),
        description: String::new(),
        country: "IT".into(),
        severity: "high".into(),
        status: "open".into(),
        detected_at: JAN31 - HOUR,
        confirmed_at,
        threat_ids_json: "[3,7]".into(),
        early_warning_sent_at: None,
        early_warning_ref: String::new(),
        notification_sent_at: None,
        notification_ref: String::new(),
        final_report_sent_at: None,
        final_report_ref: String::new(),
        created_by: "boss".into(),
        created_at: JAN31,
        updated_at: JAN31,
        closed_at: None,
    }
}

#[test]
fn deadlines_follow_the_profile() {
    let p = profile("IT");
    let waiting = deadlines::countdown(&incident(None), &p, JAN31);
    assert!(waiting.iter().all(|s| s.state == "waiting" && s.due_at.is_none()));

    let mut inc = incident(Some(JAN31));
    let now = JAN31 + 30.0 * HOUR;
    let c = deadlines::countdown(&inc, &p, now);
    assert_eq!(c[0].due_at, Some(JAN31 + 24.0 * HOUR));
    assert_eq!((c[0].state, c[0].remaining_secs), ("overdue", Some(-6.0 * HOUR)));
    assert_eq!(c[1].due_at, Some(JAN31 + 72.0 * HOUR));
    assert_eq!(c[1].state, "pending");
    // final report counted provisionally from the 72 h deadline: 2026-02-03 10:00 + 1 month = 2026-03-03 10:00
    assert!(c[2].provisional);
    assert_eq!(c[2].due_at, Some(1_772_532_000.0));

    inc.early_warning_sent_at = Some(JAN31 + 25.0 * HOUR);
    // notification sent on 31 January 20:00: one calendar month later is 28 February (2026 is not a leap year)
    inc.notification_sent_at = Some(JAN31 + 10.0 * HOUR);
    let c = deadlines::countdown(&inc, &p, now);
    assert_eq!((c[0].state, c[0].remaining_secs), ("sent_late", None));
    assert_eq!(c[1].state, "sent");
    assert!(!c[2].provisional);
    assert_eq!(c[2].due_at, Some(1_772_308_800.0));
}

#[test]
fn reminders_come_near_the_deadline_and_never_for_provisional_ones() {
    let p = profile("DE");
    let mut inc = incident(Some(JAN31));
    inc.title = "Payroll database leaked".into();
    let c = deadlines::countdown(&inc, &p, JAN31 + 20.0 * HOUR);
    assert_eq!(reminders::due_kind(&c[0]), Some("soon"));
    assert_eq!(reminders::due_kind(&c[1]), None);
    assert_eq!(reminders::due_kind(&c[2]), None);
    let c = deadlines::countdown(&inc, &p, JAN31 + 80.0 * HOUR);
    assert_eq!(reminders::due_kind(&c[1]), Some("overdue"));
    assert_eq!(reminders::due_kind(&c[2]), None, "provisional");
    let m = reminders::message(&inc, &p.authority.name, &c[1], "overdue", Lang::En);
    assert_eq!(m.title, "NIS2 incident #1: notification deadline passed 8 h ago");
    assert!(!m.details.contains(&inc.title) && m.details.contains("does not send"));
}

#[test]
fn reminder_text_follows_the_language() {
    let p = profile("DE");
    let inc = incident(Some(JAN31));
    let c = deadlines::countdown(&inc, &p, JAN31 + 20.0 * HOUR);
    for kind in ["soon", "overdue"] {
        for lang in [Lang::It, Lang::De, Lang::En, Lang::Fr, Lang::Es] {
            let m = reminders::message(&inc, &p.authority.name, &c[0], kind, lang);
            assert!(!m.title.is_empty() && !m.details.is_empty(), "{lang:?}");
            assert!(m.title.contains("NIS2") && m.details.contains(&p.authority.name), "{lang:?}: {}", m.details);
        }
        let it = reminders::message(&inc, &p.authority.name, &c[0], kind, Lang::It);
        let en = reminders::message(&inc, &p.authority.name, &c[0], kind, Lang::En);
        assert_ne!((it.title, it.details), (en.title, en.details));
    }
    let it = reminders::message(&inc, &p.authority.name, &c[0], "soon", Lang::It);
    assert!(it.title.contains("preallarme"), "{}", it.title);
}

#[test]
fn input_is_validated() {
    let now = JAN31;
    let known = |c: &str| c == "IT" || c == "DE";
    let ok = json!({"title": " Outage ", "country": "it", "severity": "critical", "detected_at": "2026-01-31T08:00:00Z", "confirmed_at": "2026-01-31T09:00:00Z", "threat_ids": [7, 3, 7]});
    let f = input::fields(ok.as_object().unwrap(), None, now, known).unwrap();
    assert_eq!((f.title.as_str(), f.country.as_str(), f.threat_ids.clone()), ("Outage", "IT", vec![3, 7]));
    assert_eq!(f.confirmed_at, Some(JAN31 - HOUR));
    for (body, code) in [
        (json!({"country": "IT"}), "bad_title"),
        (json!({"title": "a\u{7}", "country": "IT"}), "bad_title"),
        (json!({"title": "a", "country": "FR"}), "bad_country"),
        (json!({"title": "a", "country": "IT", "severity": "bad"}), "bad_severity"),
        (json!({"title": "a", "country": "IT", "confirmed_at": now + 3.0 * 86_400.0}), "bad_time"),
        (json!({"title": "a", "country": "IT", "confirmed_at": 5}), "bad_time"),
        (json!({"title": "a", "country": "IT", "detected_at": now, "confirmed_at": now - HOUR}), "confirmed_before_detected"),
        (json!({"title": "a", "country": "IT", "threat_ids": [0]}), "bad_threats"),
        (json!({"title": "a".repeat(input::TITLE_MAX + 1), "country": "IT"}), "bad_title"),
    ] {
        assert_eq!(input::fields(body.as_object().unwrap(), None, now, known), Err(code), "{body}");
    }
    // an update keeps what the body leaves out
    let base = incident(Some(JAN31));
    let f = input::fields(json!({"severity": "low"}).as_object().unwrap(), Some(&base), now, known).unwrap();
    assert_eq!((f.title.as_str(), f.severity.as_str(), f.confirmed_at, f.threat_ids), ("t", "low", Some(JAN31), vec![3, 7]));
    assert_eq!(input::sent(json!({"sent": false}).as_object().unwrap(), now), Ok((None, String::new())));
    assert_eq!(input::sent(json!({"reference": "CSIRT-42"}).as_object().unwrap(), now), Ok((Some(now), "CSIRT-42".into())));
    assert!(input::sent(json!({"reference": "x".repeat(200)}).as_object().unwrap(), now).is_err());
}

#[tokio::test]
async fn store_keeps_history_and_reminders_go_once() {
    let ctx = ctx("store").await;
    let now = crate::util_time::now_secs();
    let id = store::create(&ctx.pool, &fields("IT", Some(now - 20.0 * HOUR)), "boss").await.unwrap();
    let inc = super::incident(&ctx.pool, id).await.unwrap();
    assert_eq!((inc.status.as_str(), inc.threat_ids()), ("open", vec![3, 7]));
    assert!(super::incident(&ctx.pool, id + 1).await.is_none());

    let first = reminders::due_reminders(&ctx, now).await;
    assert_eq!(first.len(), 1, "early warning due in 4 h");
    assert!(reminders::due_reminders(&ctx, now).await.is_empty(), "sent once");

    store::mark_sent(&ctx.pool, id, "early_warning", Some(now), "CSIRT-1", "boss").await.unwrap();
    store::mark_sent(&ctx.pool, id, "early_warning", None, "", "boss").await.unwrap();
    assert_eq!(reminders::due_reminders(&ctx, now).await.len(), 1, "cleared stage is reminded again");

    store::set_open(&ctx.pool, id, false, "boss").await.unwrap();
    assert!(reminders::due_reminders(&ctx, now + 100.0 * HOUR).await.is_empty(), "closed incidents are quiet");

    let actions: Vec<String> = store::events(&ctx.pool, id).await.unwrap().into_iter().map(|e| e.action).collect();
    assert_eq!(actions, ["created", "confirmed", "reminder", "stage_sent", "stage_unmarked", "reminder", "closed"]);
}

fn peer() -> ConnectInfo<SocketAddr> {
    ConnectInfo("127.0.0.1:5000".parse().unwrap())
}

async fn json_of(response: axum::response::Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn routes_create_mark_and_read() {
    let ctx = ctx("routes").await;
    let (status, countries) = json_of(routes::list_countries(State(ctx.clone())).await).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(countries["countries"].as_array().unwrap().len(), 2);

    let body = Bytes::from(json!({"title": "Outage", "country": "DE", "confirmed_at": crate::util_time::now_secs() - HOUR}).to_string());
    let (status, created) = json_of(routes::create_incident(State(ctx.clone()), peer(), HeaderMap::new(), body).await).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_i64().unwrap();
    assert_eq!(created["deadlines"][0]["state"], "pending");
    assert!(created["authority"]["portal_url"].as_str().unwrap().contains("bsi.bund.de"));

    let bad = Bytes::from(json!({"title": "x", "country": "XX"}).to_string());
    let (status, _) = json_of(routes::create_incident(State(ctx.clone()), peer(), HeaderMap::new(), bad).await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let sent = Bytes::from(json!({"reference": "BSI-2026-1"}).to_string());
    let (status, marked) =
        json_of(routes::mark_stage_sent(State(ctx.clone()), peer(), HeaderMap::new(), Path((id.to_string(), "early_warning".into())), sent).await).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((marked["deadlines"][0]["state"].as_str(), marked["early_warning_ref"].as_str()), (Some("sent"), Some("BSI-2026-1")));
    let (status, _) =
        json_of(routes::mark_stage_sent(State(ctx.clone()), peer(), HeaderMap::new(), Path((id.to_string(), "other".into())), Bytes::new()).await).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, one) = json_of(routes::get_incident(State(ctx.clone()), Path(id.to_string())).await).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(one["events"].as_array().unwrap().len(), 3);
    let (status, _) = json_of(routes::get_incident(State(ctx.clone()), Path("999".into())).await).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, list) = json_of(routes::list_incidents(State(ctx.clone())).await).await;
    assert_eq!(list["incidents"].as_array().unwrap().len(), 1);
}

#[test]
fn nis2_routes_are_admin_only_in_every_method() {
    use crate::access_control::{required_level, Level};
    use axum::http::Method;
    for (method, path) in [(Method::GET, "/api/nis2/incidents"), (Method::GET, "/api/nis2/countries"), (Method::POST, "/api/nis2/incidents/1/stages/notification/sent")] {
        assert_eq!(required_level(&method, path), Level::Admin, "{method} {path}");
    }
}
