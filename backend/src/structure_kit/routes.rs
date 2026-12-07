// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/structure/kits*`. The list is a read of the Monitor area; preview and apply are POST,
//! so Admin level (`access_control`: every write without a rule needs Admin). The apply goes to
//! the security audit log by kit id and node counts only (names are user text).
//!
//! - `GET /api/structure/kits`: `{kits: [{id, title: {lang: text}, buildings, floors, zones}]}`
//! - `POST /api/structure/kits/:id/preview` and `.../apply`, body
//!   `{lang, site_id}` (an existing site) or `{lang, site: {name, legacy_location}}` (a new one):
//!   the `Plan` (`apply` answers 201 with the ids filled in): rooms labelled "<building> · <floor>"
//!   (503 `conversion_pending` before the conversion of session 4p)
//!
//! Refusals are `{"detail": <English text>, "code": <fixed code>}`.

use super::plan::{self, KitError, Target};
use super::{lang_of, Kit};
use crate::context::AppContext;
use crate::structure::store::{self, Node};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::net::SocketAddr;

const BASE: &str = "/api/structure/kits";

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("structure kit storage error: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
}

fn kit_error(e: KitError) -> Response {
    match e {
        KitError::SiteNotFound => refused(StatusCode::NOT_FOUND, "Site not found", "site_not_found"),
        KitError::Duplicate => refused(StatusCode::CONFLICT, "A site with this name or location already exists", "duplicate"),
        KitError::Full(_) => refused(StatusCode::CONFLICT, "Limit reached", "limit_reached"),
        KitError::Db(e) => storage_error(e),
    }
}

/// `GET /api/structure/kits`
pub async fn list_kits(State(ctx): State<AppContext>) -> Response {
    let kits: Vec<Value> = super::builtin(&ctx.settings.project_root)
        .iter()
        .map(|k| {
            let (buildings, floors, zones) = k.sizes();
            json!({ "id": k.id, "title": k.title, "buildings": buildings, "floors": floors, "zones": zones })
        })
        .collect();
    Json(json!({ "kits": kits })).into_response()
}

/// The language and target of a preview or apply body.
pub fn parse_request(body: &[u8]) -> Result<(&'static str, Target), &'static str> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else { return Err("bad_json") };
    let lang = lang_of(map.get("lang").and_then(Value::as_str));
    match (map.get("site_id"), map.get("site")) {
        (Some(id), None) => match id.as_i64().filter(|n| *n > 0) {
            Some(n) => Ok((lang, Target::Site(n))),
            None => Err("bad_site"),
        },
        (None, Some(site @ Value::Object(_))) => {
            let raw = serde_json::to_vec(site).map_err(|_| "bad_json")?;
            let draft = store::parse_draft(Node::Site, &raw)?;
            Ok((lang, Target::NewSite(draft)))
        }
        _ => Err("bad_site"),
    }
}

async fn prepare(ctx: &AppContext, raw_id: &str, body: &[u8]) -> Result<(Kit, &'static str, Target), Response> {
    crate::structure::routes::ready(ctx).await?;
    let (lang, target) = parse_request(body).map_err(|code| refused(StatusCode::BAD_REQUEST, "Invalid kit request", code))?;
    let kit = super::find(&ctx.settings.project_root, raw_id).ok_or_else(|| refused(StatusCode::NOT_FOUND, "Kit not found", "kit_not_found"))?;
    Ok((kit, lang, target))
}

/// `POST /api/structure/kits/:id/preview`
pub async fn preview_kit(State(ctx): State<AppContext>, Path(id): Path<String>, body: Bytes) -> Response {
    let (kit, lang, target) = match prepare(&ctx, &id, &body).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match plan::preview(&ctx.pool, &kit, &target, lang, ctx.settings.lite).await {
        Ok(p) => Json(p).into_response(),
        Err(e) => kit_error(e),
    }
}

/// `POST /api/structure/kits/:id/apply`
pub async fn apply_kit(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let (kit, lang, target) = match prepare(&ctx, &id, &body).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let by = crate::security_routes::current_user(&ctx, peer, &headers, BASE).await;
    match plan::apply(&ctx.pool, &kit, &target, lang, &by, ctx.settings.lite).await {
        Ok(p) => {
            let c = p.create;
            let text = format!("Structure kit '{}' applied to site #{}: {} site, {} rooms created", kit.id, p.site.id.unwrap_or_default(), c.sites, c.zones);
            crate::vuln::routes::audit(&ctx, peer, &headers, BASE, "STRUCTURE_KIT_APPLIED", &text).await;
            (StatusCode::CREATED, Json(p)).into_response()
        }
        Err(e) => kit_error(e),
    }
}
