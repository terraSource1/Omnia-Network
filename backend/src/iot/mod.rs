// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia IoT (session 15): recognising the smart devices on the LAN, protecting them, and advice
//! per device when a known vulnerability touches something the company has.
//!
//! Contract: `omnia-agent-notes/session15-spec.md`. Parts:
//! - A: light, read-only, LAN-only probes (SSDP/UPnP, mDNS, HTTP/TLS, ports) into `iot_observations` (`probe`)
//! - B: fixed-rule classification into `iot_devices`, policy threats, botnet behaviour, routes
//!   (`classify`, `rules`, `policy`, `behaviour`, `routes`)
//! - C: advice per device and vulnerability on the existing channels (`advice`, `advice_job`, `routes_advice`)
//! - D: the "Smart devices (IoT)" section, texts in 5 languages, docs
//! - session 19h B: a person's verdict (category, IoT or not) that the classifier never overwrites (`manual`)
//!
//! Shared by everyone (skeleton, owned by the integrator): `db` (schema), `evidence` (sources, keys,
//! caps and text cleaning), the categories below. Every probe answer is attacker data: it is cleaned
//! with `evidence::clean` before it is stored and never decides an action by itself.
//! Routes live under `/api/iot/` (area `inventario-hardware`); writes, the advice and the settings are
//! Admin only (`access_control`).

pub mod advice;
pub mod advice_job;
pub mod advice_to_check;
pub mod behaviour;
pub mod classify;
pub mod db;
pub mod evidence;
pub mod kinds;
pub mod manual;
pub mod pack_rules;
pub mod policy;
pub mod probe;
pub mod routes;
pub mod routes_advice;
pub mod rules;

use crate::context::AppContext;
use axum::Router;

/// Every category a device can be given (`iot.category.<id>` in the UI).
pub const CATEGORIES: [&str; 19] = [
    "smart_appliance",
    "camera",
    "tv_media",
    "speaker",
    "smart_plug_light",
    "hub",
    "printer",
    "router_ap",
    "nas",
    "voip",
    "game_console",
    "computer",
    "phone_tablet",
    "medical",
    // session 19e: factories, warehouses, offices
    "industrial",
    "logistics",
    "access_control",
    "av_conference",
    "unknown",
];

/// Categories counted as IoT (`iot_devices.is_iot = 1`): the first six, `voip`, and the office
/// devices of session 19e that are smart gadgets on the office network (`access_control`: badge
/// readers, door intercoms; `av_conference`: conference systems, projectors, displays), which get
/// the same alerts, botnet watch and "isolate it" advice as a camera.
/// Not IoT: `medical` (a label and the proposal of a biomedical card), `industrial` (PLCs, drives,
/// robots: isolating or restarting one stops a line, so never the "isolate it" advice, the alerts
/// or the botnet watch; proposed for the OT inventory instead) and `logistics` (handheld terminals,
/// forklift terminals, scales, AGVs: the warehouse stops without them, same reasoning).
pub fn is_iot_category(category: &str) -> bool {
    matches!(category, "smart_appliance" | "camera" | "tv_media" | "speaker" | "smart_plug_light" | "hub" | "voip" | "access_control" | "av_conference")
}

/// The vulnerability asset kind of a recognised device (`vuln_findings.asset_kind`, asset_id = `iot_devices` rowid).
pub const VULN_ASSET_KIND: &str = "iot";

/// Every IoT route; merged once in `app::router`.
pub fn routes() -> Router<AppContext> {
    Router::new().merge(routes::routes()).merge(routes_advice::routes()).merge(manual::routes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iot_categories_are_the_first_six_voip_and_office_gadgets() {
        let iot: Vec<&str> = CATEGORIES.iter().copied().filter(|c| is_iot_category(c)).collect();
        assert_eq!(iot, ["smart_appliance", "camera", "tv_media", "speaker", "smart_plug_light", "hub", "voip", "access_control", "av_conference"]);
        // a PLC or a forklift terminal never gets the IoT alerts or the "isolate it" advice
        assert!(!is_iot_category("industrial") && !is_iot_category("logistics") && !is_iot_category("medical"));
    }
}
