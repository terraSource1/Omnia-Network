# Session 10: Structure Monitor 2.0 and structure kits

Site -> building -> floor -> zone hierarchy, data filtered on the server by the user's site and
department, and ready-made environments. Owner of this file: D (each agent
fills its own heading; D merges them).

## A. Hierarchy backend (`backend/src/structure/`)

- Tables (created on first use, Rust-only, listed in `RUST_ONLY_TABLES`): `structure_sites`
  (`legacy_location`: the location string the site stands for), `structure_buildings`,
  `structure_floors` (`level`), `structure_zones` (`department`), `structure_device_zones`
  (kind `hardware` | `ot`, device id -> zone; no column added to the inventory tables).
- Names are unique per parent (case-insensitive), at most 80 characters, no control characters.
- Caps per parent / in total (Lite in brackets): sites 200 (50); buildings 50 per site, 1000 in
  total (20 / 250); floors 100 per building, 2000 (30 / 500); zones 200 per floor, 5000 (50 / 1500).
- Routes: `GET /api/structure/tree` (the tree within the caller's scope, counts and status per
  node), `GET /api/structure/zones/:id/devices`, `GET /api/structure/legacy-locations` (Admin),
  `POST/PUT/DELETE` on sites, buildings, floors, zones, `PUT /api/structure/devices/:kind/:id`
  (Admin, audited), `GET /api/structure/unplaced?q=` (Admin: hardware and OT assets placed in no
  zone, searched by name, IP, type or department, at most 200 with the total; session 19l).
- Writes stay Admin level: a site's legacy location and the zone a device sits in decide what
  Local users see, so changing them is an access decision.
- Moving and ordering (session 20x, `structure/moves.rs`): `POST /api/structure/{sites,buildings,floors,zones}/:id/move`
  `{parent_id?, position?}` puts a building, floor or zone under another parent of the level above
  (everything below it moves too, placed devices included) and/or at a position among its
  siblings. Sites, buildings and zones keep a manual order (`sort_order`, 0 = never ordered, by
  name; added to existing tables on first use); floors are ordered by their `level`, so a position
  is refused for them, as a parent for a site (`bad_move`). Audit `STRUCTURE_NODE_MOVED`.
- Deleting a zone that holds devices needs a choice (session 20x): `?devices=unplace` (they stay in
  the inventory, in no zone) or `?devices=move&to=<zone id>`; without it 409 `has_devices`. No
  device ever leaves the inventory.
- Status per node by fixed rules: `empty`, `unknown`, `ok` (none offline), `warning` (some
  offline), `critical` (offline and none online).

_(A: complete or correct this section.)_

## B. Server-side scope filtering

(From PR #245, branch `claude/s10-scope`.) Global users and Admin-level roles (Administrator, IT Manager) see everything; a Local user sees only their site and department, and "Tutti" means the whole site.

### How it works
- `firewall::require_access` (the access middleware) now calls `scope::gate` after the session check: it resolves the session's scope once per request (one indexed `users` lookup, only for non-Admin roles), refuses with **403 `{"detail":"scope_not_allowed"}`** every route a restricted scope may not open, and puts the `Scope` in the request extensions.
- `src/scope_rules.rs` classifies every route below Admin as **FILTERED** (the handler narrows its SQL), **FREE** (no site/department data) or **NETWORK_WIDE** (refused to restricted users). A route in no list is refused to restricted users, so a new route starts closed; `tests/scope_filtering.rs::every_route_below_admin_is_classified` fails until a new route is classified.
- `src/scope.rs`: the `Scope` extractor (fails closed when the middleware did not run) and SQL fragments with binds, applied **in SQL, before fetching**: `hardware(alias)` (device placed in the user's site through the hierarchy, `structure::device_filter`, plus the inventory department `Reparto` when the user has one; "Tutti" = every department), `by_mac` / `by_ip` / `by_mac_or_ip` (rows naming an in-scope device), `by_location` (rows with a site column: calendar items and scan results; a "Tutte" row covers other sites, so it is not shown), `ot(alias)`.
- `src/scope_events.rs`: the WebSocket `/ws/it-assets` forwards to a restricted socket only events that name at least one device and only in-scope devices (MACs/IPv4 found anywhere in the JSON; device set re-read every 60 s). Events without a device (scan progress, network-wide summaries) are not sent to restricted users.
- The overview response cache only serves/stores the unrestricted answer.
- A device placed in no zone yet (session 19l) still belongs to a site when the hierarchy says which one: when there is exactly one site, it is that site; otherwise (hardware) its inventory department `Reparto` decides when zones of that site, and of no other site, carry that department. In every other case it belongs to no site and a Local user does not see it (fail closed). A device placed in a zone belongs to that zone's site only. A Local user without a location sees nothing.
- A session whose user row no longer exists: Administrator and IT Manager stay unrestricted, every other role sees nothing (fail closed).

### Endpoint inventory
FILTERED in SQL (Local users get their site/department only):
| Route | Filter |
|---|---|
| GET `/api/it-assets/overview` | devices, departments summary, APs used by in-scope devices, recent logs by MAC; cache bypassed |
| GET `/api/it-assets/devices`, `/export-csv`, `/reliability` | `hardware()` |
| PUT/DELETE `/api/it-assets/devices/:id` | 404 outside scope |
| GET `/api/it-assets/alarms` (paged; total and unresolved count narrowed), POST `/alarms/:id/resolve` | `by_mac(MAC_Address)` (+ unresolved count); 404 outside |
| GET `/api/it-assets/access-points` | APs with in-scope devices, counts of in-scope devices only |
| GET `/api/fleet/muletti/disconnections` | events + stats by MAC, vehicles by `hardware()` |
| GET/DELETE `/api/fleet/maintenance/evaluations` | `by_mac`; 404 outside |
| GET `/api/fleet/sectors` | sectors are shared master data; member devices narrowed |
| GET inventory / evaluations PDFs (6 paths) | same filters as the lists |
| GET `/api/printers/list`, `/jobs/recent`, `/pairing/:t`; POST `/pairing`, `/network-print` | `hardware()`, jobs by terminal MAC/IP; pairing only for in-scope terminals |
| GET `/api/calendar/items`, `/items/:id`, `/results`, `/results/:id`, `/results/compare`, `/export/ical`, `/export/csv`; PUT/DELETE items, reschedule, DELETE result | `by_location(location, department)`; 404 outside; POST `/schedule` forces the user's site/department |
| GET `/api/security/threats` (paged; active count narrowed), `/api/security/quarantined` | `by_mac_or_ip` |
| GET `/api/ot/assets` | `ot()` (placement in the hierarchy) |
| GET `/api/warehouses` | warehouse whose city or name is the user's site |
| GET `/ws/it-assets` | event filter above |
| GET `/api/structure/tree`, `/legacy-locations`, `/zones/:id/devices` | cut by agent A's handlers |

NETWORK_WIDE (403 `scope_not_allowed` for Local users) — data with no site attribution or shared master data:
logs/FIM/Wazuh, flows, metrics/triggers/service checks, server nodes/metrics, SNMP devices/traps/MAC ports, rogue devices, unregistered devices, scan history and scan subnets/config, exceptions, ping-single, hardware discovery log, disconnection log file, anomalies/baseline, automation log and assignment rules, digests, compliance evidence/PDF, security score/report PDF/canary/cable diagnostics/threat-intel stats, crawler, endpoint scan hits, vulnerability assets, NIS2 report PDF, the assistant routes (`/api/ai/*` data and ask/stream/troubleshoot/incident, threat explain), and writes to shared master data (departments, warehouses, sectors, vertical presets, access points).

FREE (no site data): structure kit templates (`GET /api/structure/kits`), own session/2FA/language, system status, settings readers, reference lists (departments, presets, CSV template, holidays), engine status (malware engine, threat-intel status, enforcement, cache, vuln/flows/logs/snmp/rogue/winrm settings), printer reachability probe, endpoint agent rule/key reads, compliance incident plan, creating devices/alarms/evaluations/assets.

Admin-only already (NIS2, suppliers, users, backups, notifications, agents, WinRM hosts...): unchanged, Admin-level roles are never restricted.

## C. Per-floor map (dropped)

Built in PR #246 (`claude/s10-map`) and left out of session 10 on the owner's decision (2026-11-05):
not needed. The branch stays on GitHub; nothing of it is merged.

## D. Structure kits and the Structure Monitor 2.0 view

### Kits (`backend/rules/structure_kits/`, `backend/src/structure_kit/`)

- One JSON file per kit, read by path (relative to the project root) on each request; the
  files are a few KB, nothing stays in memory. Shipped kits: `office`, `warehouse`,
  `production_hall`, `retail`, `school_clinic`.
- Format: `{id, title: {it, de, en, fr, es}, buildings: [{name, floors: [{name, level, zones:
  [{name}]}]}]}`; every name in the 5 languages. Unknown fields are refused. Checked on load:
  id `[a-z0-9_]` equal to the file name, names 1-80 characters without control characters or
  surrounding spaces, sibling names different in every language, level -20..200, at most 10
  buildings, 20 floors per building, 40 zones per floor, 300 nodes, 64 KB per file, 32 files.
  A broken file is logged and left out. A kit id from a request is checked, then compared with
  the loaded kits; it is never used as a path.
- Zones of a kit have no department: the Admin sets it later (it drives the department scope).

### Routes (area Monitor; POST is Admin level)

| Route | Answer |
|---|---|
| `GET /api/structure/kits` | `{kits: [{id, title, buildings, floors, zones}]}` |
| `POST /api/structure/kits/:id/preview` | the plan, nothing written |
| `POST /api/structure/kits/:id/apply` | 201 with the plan and every id filled in; audit `STRUCTURE_KIT_APPLIED` |

Body: `{lang, site_id}` for an existing site or `{lang, site: {name, legacy_location}}` for a new
one (validated like `POST /api/structure/sites`). `lang` picks the names (English when unknown).
Refusals `{detail, code}`: `bad_json`, `bad_site`, `name_required`, `too_long`, `bad_text` (400),
`kit_not_found`, `site_not_found` (404), `duplicate` (409: a new site whose name or legacy
location is in use), `limit_reached` (409: a cap would be passed).

### Never overwrites, all or nothing

- A kit node "exists" when its parent exists and has a child with the same name
  (case-insensitive, the hierarchy's own rule). It is kept as it is (name, level, department
  untouched) and only its missing children are added; nodes the Admin created that the kit does
  not know stay.
- The plan reports `create` and `keep` counts per level, `fits` and `full` (the level that would
  pass a cap). Caps are checked for the whole plan, per parent and in total, with the Lite caps
  under `OMNIA_PROFILE=lite`.
- The apply recomputes the plan inside one `BEGIN IMMEDIATE` transaction and inserts the missing
  nodes there: either every node is created or none. Applying the same kit twice creates nothing
  the second time.

### Structure Monitor 2.0 view

- `frontend/js/views/structure_tree.js` (`Omnia.structure.view`): `fleet_sectors.js` mounts it
  under the toolbar of the Structure Monitor (one line). Breadcrumb navigation all sites -> site
  -> building -> floor -> zone; each level lists its children as buttons with counts (online,
  offline, total) and a status badge; a zone lists its
  devices. Only what `GET /api/structure/tree` returns is shown, so a Local user sees the sites of
  their scope; the server decides. Admins see devices not placed in any zone as a count.
- `frontend/js/views/structure_tree_edit.js` (`Omnia.structure.edit`, session 19l): Administrators
  add a site (name, legacy location with the known locations as suggestions), a building, a floor
  (level -20..200) or a zone (department with the departments as suggestions) under the current
  node, edit the current node and delete it (the server refuses `has_children`; deleting a zone
  frees its devices). In a zone, "Place devices in this zone" opens a search over
  `GET /api/structure/unplaced` and each device row has "Take out of the zone"
  (`PUT /api/structure/devices/:kind/:id` with `{zone_id}` or `{zone_id: null}`). Every refusal
  code has its own text (`structure.error.*`).
- `frontend/js/views/structure_tree_move.js` (`Omnia.structure.move`, session 20x): "Move" (building,
  floor, zone: pick the new parent), ▲/▼ (site, building, zone), "Move to another zone" on each
  device row, and the "what happens to the devices" form when a zone that holds devices is deleted.
- `frontend/js/views/structure_kit_wizard.js` (`Omnia.structure.kit`): Admin only, three steps
  (kit, site: existing or new with optional legacy location, preview with new / already exists
  marks), then Create. The view jumps to the site afterwards.
- Styles in `frontend/css/structure.css`; texts under `structure.*` and `structkit.*` in the
  5 languages. Every name is escaped.

### Tests

- `cargo test --lib structure::` (scope rule for devices in no zone: one site, two sites by
  department, placed devices, a department shared by two sites) and `cargo test --test
  structure_hierarchy` (unplaced list and search, place / take out, rename and delete a zone,
  Manager refused); `node backend/tests/test_structure_tree_edit_ui.js` (editing UI).
- `cargo test --lib structure_kit`: shipped kits valid, validation refusals, kit id never a path,
  request parsing, preview writes nothing, apply creates everything once, existing nodes kept and
  merged, a cap refuses the whole kit (Lite) and nothing is written.
