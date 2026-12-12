// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Agent groups (endpoint_groups.rs) over HTTP: the group CRUD and its validation (4xx JSON
//! errors), Admin-only changes, membership of an agent (one group at most, shown in the agent
//! list), the effective file-integrity list (own paths plus the group's, de-duplicated, capped),
//! and a deleted group that takes its memberships but no agent.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::log_collector::fim;
use omnia_backend_rust::{endpoint_agents, endpoint_groups, sessions};
use serde_json::{json, Value};
use tower::ServiceExt;

async fn call(app: &TestApp, role: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let token = sessions::create(&app.pool, "someone", role, "10.99.0.7").await.unwrap();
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

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    endpoint_groups::ensure_tables(&app.pool).await.unwrap();
    app
}

/// A live agent row (enrolment is not needed to test the groups).
async fn agent(app: &TestApp, id: i64, os: &str) {
    sqlx::query("INSERT INTO endpoint_agents (id, hostname, os, token_hash, enrolled_at) VALUES (?, ?, ?, ?, 0)")
        .bind(id)
        .bind(format!("pc{id}"))
        .bind(os)
        .bind(format!("hash{id}"))
        .execute(&app.pool)
        .await
        .unwrap();
}

async fn create(app: &TestApp, name: &str) -> i64 {
    let (status, body) = call(app, "Administrator", "POST", "/api/endpoint/groups", Some(json!({ "name": name }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["id"].as_i64().unwrap()
}

async fn refused(app: &TestApp, role: &str, method: &str, uri: &str, body: Option<Value>, status: StatusCode, code: &str) {
    let (got, answer) = call(app, role, method, uri, body).await;
    assert_eq!(got, status, "{method} {uri}: {answer}");
    if !code.is_empty() {
        assert_eq!(answer["code"], code, "{method} {uri}: {answer}");
    }
}

#[tokio::test]
async fn endpoint_groups_crud_and_validation() {
    let app = app("endpoint-groups-crud").await;
    let web = create(&app, "  Web  ").await;
    let (_, list) = call(&app, "Administrator", "GET", "/api/endpoint/groups", None).await;
    assert_eq!(list["count"], 1);
    assert_eq!(list["groups"][0]["name"], "Web", "the name is trimmed");
    assert_eq!(list["groups"][0]["members"], 0);
    assert_eq!(list["max_groups"], endpoint_groups::MAX_GROUPS);

    // names: 1 to 60 characters, unique ignoring case
    refused(&app, "Administrator", "POST", "/api/endpoint/groups", Some(json!({ "name": "WEB" })), StatusCode::CONFLICT, "group_name_taken").await;
    refused(&app, "Administrator", "POST", "/api/endpoint/groups", Some(json!({ "name": "   " })), StatusCode::BAD_REQUEST, "bad_name").await;
    refused(&app, "Administrator", "POST", "/api/endpoint/groups", Some(json!({ "name": "x".repeat(61) })), StatusCode::BAD_REQUEST, "bad_name").await;
    refused(&app, "Administrator", "POST", "/api/endpoint/groups", Some(json!({ "name": 7 })), StatusCode::BAD_REQUEST, "bad_name").await;
    refused(&app, "Administrator", "POST", "/api/endpoint/groups", Some(json!([1])), StatusCode::BAD_REQUEST, "invalid_body").await;
    refused(&app, "Administrator", "POST", "/api/endpoint/groups", Some(json!({ "name": "Paths", "fim_paths": ["../etc"] })), StatusCode::BAD_REQUEST, "bad_path").await;
    refused(&app, "Administrator", "POST", "/api/endpoint/groups", Some(json!({ "name": "Paths", "fim_paths": "/etc" })), StatusCode::BAD_REQUEST, "bad_paths").await;

    // rename: unique, and the same group may keep its name
    let office = create(&app, "Ufficio").await;
    refused(&app, "Administrator", "PUT", &format!("/api/endpoint/groups/{office}"), Some(json!({ "name": "web" })), StatusCode::CONFLICT, "group_name_taken").await;
    let (status, _) = call(&app, "Administrator", "PUT", &format!("/api/endpoint/groups/{office}"), Some(json!({ "name": "ufficio" }))).await;
    assert_eq!(status, StatusCode::OK);
    refused(&app, "Administrator", "PUT", &format!("/api/endpoint/groups/{office}"), Some(json!({})), StatusCode::BAD_REQUEST, "nothing_to_change").await;
    refused(&app, "Administrator", "PUT", "/api/endpoint/groups/999", Some(json!({ "name": "Nope" })), StatusCode::NOT_FOUND, "group_not_found").await;
    refused(&app, "Administrator", "PUT", "/api/endpoint/groups/abc", Some(json!({ "name": "Nope" })), StatusCode::UNPROCESSABLE_ENTITY, "").await;

    // group FIM paths: validated like an agent's list, stored, listed
    let (status, body) = call(&app, "Administrator", "PUT", &format!("/api/endpoint/groups/{web}"), Some(json!({ "fim_paths": ["/srv/app/", "/srv/app/", " /etc/hosts "] }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, list) = call(&app, "Administrator", "GET", "/api/endpoint/groups", None).await;
    let web_row = list["groups"].as_array().unwrap().iter().find(|g| g["id"] == web).unwrap();
    assert_eq!(web_row["fim_paths"], json!(["/srv/app/", "/etc/hosts"]));
    refused(&app, "Administrator", "PUT", &format!("/api/endpoint/groups/{web}"), Some(json!({ "fim_paths": ["relative"] })), StatusCode::BAD_REQUEST, "bad_path").await;
    let too_many: Vec<String> = (0..=fim::MAX_PATHS).map(|i| format!("/srv/{i}")).collect();
    refused(&app, "Administrator", "PUT", &format!("/api/endpoint/groups/{web}"), Some(json!({ "fim_paths": too_many })), StatusCode::BAD_REQUEST, "too_many_paths").await;
    // an empty list clears the group's paths
    let (status, _) = call(&app, "Administrator", "PUT", &format!("/api/endpoint/groups/{web}"), Some(json!({ "fim_paths": [] }))).await;
    assert_eq!(status, StatusCode::OK);
    let (_, list) = call(&app, "Administrator", "GET", "/api/endpoint/groups", None).await;
    assert_eq!(list["groups"].as_array().unwrap().iter().find(|g| g["id"] == web).unwrap()["fim_paths"], json!([]));

    // the limit of 100 groups
    for i in 2..endpoint_groups::MAX_GROUPS {
        create(&app, &format!("G{i}")).await;
    }
    refused(&app, "Administrator", "POST", "/api/endpoint/groups", Some(json!({ "name": "One too many" })), StatusCode::CONFLICT, "too_many_groups").await;
}

#[tokio::test]
async fn endpoint_group_changes_are_admin_only() {
    let app = app("endpoint-groups-admin-only").await;
    agent(&app, 41, "linux").await;
    let id = create(&app, "Web").await;
    for role in ["Worker", "Manager", "Viewer"] {
        let writes = [
            ("POST", "/api/endpoint/groups".to_string(), Some(json!({ "name": "Nope" }))),
            ("PUT", format!("/api/endpoint/groups/{id}"), Some(json!({ "name": "Nope" }))),
            ("DELETE", format!("/api/endpoint/groups/{id}"), None),
            ("PUT", "/api/endpoint/agents/41/group".to_string(), Some(json!({ "group_id": id }))),
        ];
        for (method, uri, body) in writes {
            let (status, answer) = call(&app, role, method, &uri, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{role} {method} {uri}: {answer}");
        }
    }
    // reading the list needs only a session that can see the page
    let (status, _) = call(&app, "Viewer", "GET", "/api/endpoint/groups", None).await;
    assert_eq!(status, StatusCode::OK);
    let (_, list) = call(&app, "Administrator", "GET", "/api/endpoint/groups", None).await;
    assert_eq!(list["groups"][0]["name"], "Web", "nothing was changed");
    let (_, agents) = call(&app, "Administrator", "GET", "/api/endpoint/agents", None).await;
    assert_eq!(agents["agents"][0]["group_id"], Value::Null, "no membership was set");
}

#[tokio::test]
async fn endpoint_agent_membership_is_one_group_at_most_and_shown_in_the_list() {
    let app = app("endpoint-groups-membership").await;
    agent(&app, 51, "windows").await;
    agent(&app, 52, "linux").await;
    let web = create(&app, "Web").await;
    let office = create(&app, "Ufficio").await;

    let (status, body) = call(&app, "Administrator", "PUT", "/api/endpoint/agents/51/group", Some(json!({ "group_id": web }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // one group at most: a new choice replaces the old one
    let (status, _) = call(&app, "Administrator", "PUT", "/api/endpoint/agents/51/group", Some(json!({ "group_id": office }))).await;
    assert_eq!(status, StatusCode::OK);
    let (_, agents) = call(&app, "Administrator", "GET", "/api/endpoint/agents", None).await;
    let row = |id: i64| agents["agents"].as_array().unwrap().iter().find(|a| a["id"] == id).unwrap().clone();
    assert_eq!((row(51)["group_id"].clone(), row(51)["group_name"].clone()), (json!(office), json!("Ufficio")));
    assert_eq!((row(52)["group_id"].clone(), row(52)["group_name"].clone()), (Value::Null, Value::Null), "an agent with no group");
    let (_, list) = call(&app, "Administrator", "GET", "/api/endpoint/groups", None).await;
    let members = |gid: i64| list["groups"].as_array().unwrap().iter().find(|g| g["id"] == gid).unwrap()["members"].clone();
    assert_eq!((members(web), members(office)), (json!(0), json!(1)));

    // back to no group
    let (status, _) = call(&app, "Administrator", "PUT", "/api/endpoint/agents/51/group", Some(json!({ "group_id": null }))).await;
    assert_eq!(status, StatusCode::OK);
    let (_, agents) = call(&app, "Administrator", "GET", "/api/endpoint/agents", None).await;
    assert_eq!(agents["agents"].as_array().unwrap().iter().find(|a| a["id"] == 51).unwrap()["group_id"], Value::Null);

    // bad input and unknown targets
    refused(&app, "Administrator", "PUT", "/api/endpoint/agents/51/group", Some(json!({})), StatusCode::BAD_REQUEST, "bad_group").await;
    refused(&app, "Administrator", "PUT", "/api/endpoint/agents/51/group", Some(json!({ "group_id": "3" })), StatusCode::BAD_REQUEST, "bad_group").await;
    refused(&app, "Administrator", "PUT", "/api/endpoint/agents/51/group", Some(json!({ "group_id": 0 })), StatusCode::BAD_REQUEST, "bad_group").await;
    refused(&app, "Administrator", "PUT", "/api/endpoint/agents/51/group", Some(json!({ "group_id": 999 })), StatusCode::NOT_FOUND, "group_not_found").await;
    refused(&app, "Administrator", "PUT", "/api/endpoint/agents/999/group", Some(json!({ "group_id": web })), StatusCode::NOT_FOUND, "agent_not_found").await;
    refused(&app, "Administrator", "PUT", "/api/endpoint/agents/x/group", Some(json!({ "group_id": web })), StatusCode::UNPROCESSABLE_ENTITY, "").await;
    // a revoked agent takes no group
    sqlx::query("UPDATE endpoint_agents SET revoked = 1 WHERE id = 52").execute(&app.pool).await.unwrap();
    refused(&app, "Administrator", "PUT", "/api/endpoint/agents/52/group", Some(json!({ "group_id": web })), StatusCode::CONFLICT, "agent_revoked").await;
}

#[tokio::test]
async fn endpoint_group_paths_extend_the_watched_list_of_every_member() {
    let app = app("endpoint-groups-fim").await;
    agent(&app, 61, "linux").await;
    agent(&app, 62, "linux").await;
    let web = create(&app, "Web").await;
    let (status, _) = call(&app, "Administrator", "PUT", &format!("/api/endpoint/groups/{web}"), Some(json!({ "fim_paths": ["/srv/app/", "/etc/hosts", "/etc/passwd"] }))).await;
    assert_eq!(status, StatusCode::OK);
    call(&app, "Administrator", "PUT", "/api/endpoint/agents/61/group", Some(json!({ "group_id": web }))).await;

    // own list: the defaults (not custom); effective: the defaults plus the group, de-duplicated
    let (paths, custom) = fim::watched(&app.pool, 61, "linux").await.unwrap();
    assert!(!custom);
    assert!(paths.contains(&"/srv/app/".to_string()));
    assert_eq!(paths.iter().filter(|p| *p == "/etc/hosts").count(), 1, "no duplicate");
    assert_eq!(paths.len(), fim::LINUX_DEFAULTS.len() + 1, "the defaults plus /srv/app/ only");
    // the FIM list of the Logs page: paths are the effective list, own_paths the editable one
    let (_, fim_list) = call(&app, "Administrator", "GET", "/api/logs/fim/agents", None).await;
    let entry = fim_list["agents"].as_array().unwrap().iter().find(|a| a["id"] == 61).unwrap().clone();
    assert!(entry["paths"].as_array().unwrap().contains(&json!("/srv/app/")));
    assert_eq!(entry["own_paths"], json!(fim::LINUX_DEFAULTS));
    assert_eq!(entry["custom"], false);
    // an agent with its own list keeps it, the group's paths are added
    let (status, _) = call(&app, "Administrator", "PUT", "/api/logs/fim/agents/61/paths", Some(json!({ "paths": ["/home/bob/x"] }))).await;
    assert_eq!(status, StatusCode::OK);
    let (paths, custom) = fim::watched(&app.pool, 61, "linux").await.unwrap();
    assert!(custom);
    assert_eq!(paths, ["/home/bob/x", "/srv/app/", "/etc/hosts", "/etc/passwd"]);
    // the cap: own paths first, the group fills the rest, never more than the maximum
    let own: Vec<String> = (0..fim::MAX_PATHS).map(|i| format!("/own/{i}")).collect();
    let (status, _) = call(&app, "Administrator", "PUT", "/api/logs/fim/agents/62/paths", Some(json!({ "paths": own }))).await;
    assert_eq!(status, StatusCode::OK);
    call(&app, "Administrator", "PUT", "/api/endpoint/agents/62/group", Some(json!({ "group_id": web }))).await;
    let (paths, _) = fim::watched(&app.pool, 62, "linux").await.unwrap();
    assert_eq!(paths.len(), fim::MAX_PATHS);
    assert_eq!(paths[0], "/own/0");
    // the agent's own editor is not polluted by the group: saving its list keeps the group out
    let (_, fim_list) = call(&app, "Administrator", "GET", "/api/logs/fim/agents", None).await;
    let entry = fim_list["agents"].as_array().unwrap().iter().find(|a| a["id"] == 62).unwrap().clone();
    assert_eq!(entry["own_paths"].as_array().unwrap().len(), fim::MAX_PATHS);
    assert_eq!(entry["paths"].as_array().unwrap().len(), fim::MAX_PATHS);
}

#[tokio::test]
async fn endpoint_deleting_a_group_clears_its_members_only() {
    let app = app("endpoint-groups-delete").await;
    agent(&app, 71, "windows").await;
    let web = create(&app, "Web").await;
    call(&app, "Administrator", "PUT", &format!("/api/endpoint/groups/{web}"), Some(json!({ "fim_paths": ["/srv/app/"] }))).await;
    call(&app, "Administrator", "PUT", "/api/endpoint/agents/71/group", Some(json!({ "group_id": web }))).await;
    let (status, body) = call(&app, "Administrator", "DELETE", &format!("/api/endpoint/groups/{web}"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["members"], 1);
    refused(&app, "Administrator", "DELETE", &format!("/api/endpoint/groups/{web}"), None, StatusCode::NOT_FOUND, "group_not_found").await;

    let (_, agents) = call(&app, "Administrator", "GET", "/api/endpoint/agents", None).await;
    let row = agents["agents"].as_array().unwrap().iter().find(|a| a["id"] == 71).unwrap().clone();
    assert_eq!((row["hostname"].clone(), row["group_id"].clone()), (json!("pc71"), Value::Null), "the agent stays, without a group");
    let (paths, _) = fim::watched(&app.pool, 71, "windows").await.unwrap();
    assert!(!paths.contains(&"/srv/app/".to_string()));
    let (_, list) = call(&app, "Administrator", "GET", "/api/endpoint/groups", None).await;
    assert_eq!(list["count"], 0);
}
