// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Places and rooms (sessions 10, 4p): devices placed in rooms of places, read as a tree with
//! device counts and status per node, cut to what the user may see.
//!
//! Vocabulary: the user interface says "Luogo" (place) for a `structure_sites` row and "Stanza"
//! (room) for a `structure_zones` row; tables and URLs keep `sites` and `zones`. Buildings and
//! floors are no longer levels: a room carries them as a free `label` ("Palazzina · Piano 1").
//!
//! - `scope`: `Scope` (role, Local/Global, location, department) and its visibility rules
//! - `store`: the `structure_*` tables (created on first use), validation, caps, placements
//! - `convert`: the one-time conversion of the older site -> building -> floor -> zone shape
//! - `moves`: a room to another site and/or a position among its siblings (manual order)
//! - `tree`: `tree(pool, scope)`, the devices of a room or a site, `device_filter` for other endpoints
//! - `routes`: `/api/structure/*` (reads within scope; rooms and placements at Management level,
//!   places at Admin level, audited)
//!
//! Existing location strings (users, warehouses, scheduled scans) map to a site through
//! `structure_sites.legacy_location` (or a site with the same name); nothing in the older tables
//! changes.

pub mod convert;
pub mod moves;
pub mod routes;
pub mod scope;
pub mod store;
pub mod tree;

#[cfg(test)]
mod convert_tests;
#[cfg(test)]
mod tests;

pub use scope::{Scope, ScopeKind};
pub use store::DeviceKind;
pub use tree::{device_filter, site_devices, tree, unplaced_devices, zone_devices, zone_visible, Counts, DeviceState, SiteNode, Status, Tree, UnplacedDevice, ZoneDevice, ZoneNode};
