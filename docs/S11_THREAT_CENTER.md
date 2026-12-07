# Session 11: Threat center and security news

A world-wide threat and news area. Content stays in the language each source publishes (mostly
English); labels are in the 5 UI languages. Fixed rules only: no AI, no language model, no translation model inside Omnia.

## A. Sources and import (`backend/src/threat_news/`)

From PR #248 (`claude/s11-feeds`).

### What it adds
- `backend/src/threat_news/mod.rs`, the shared contract: `NewsItem`, `NewsFilter`, `Paged<T>`, `list`, `recent_since`, `get`, `ensure_tables`. Tables are created on first use: `threat_news_items` (unique on source + external id), `threat_news_cves` (item id to CVE, for B's matching and the KEV flag) and `threat_news_sources`.
- `sources.rs`: a fixed registry of 13 sources with HTTPS URLs written in code. **Since 2026-11-11 every source that answers is on by default** (user's decision); the CISA website RSS feeds (same advisories as `cisa_csaf`) and ACSC (unreachable) stay opt-in. Each source records its licence, licence URL, attribution, whether summaries are allowed, refresh interval and size cap.
- `parse.rs`: RSS 2.0, RSS 1.0 (RDF), Atom, ENISA EUVD JSON and GitHub Advisory JSON.
  - XML is read as a stream with quick-xml. Any DTD is refused, so there is no XXE and no "billion laughs".
  - Depth, item count (500) and text lengths are capped.
  - HTML is stripped (summaries are stored as plain text) and bidi overrides are removed.
  - Links are kept only when they are `https://` (no credentials, no spaces).
  - A future date is clamped to now.
  - An HTML answer, broken XML or a feed with no items is refused as a whole.
- `fetch.rs`: GET only, HTTPS only, no redirects, 60 s timeout, size cap while the answer arrives. Nothing about the company is sent.
- `import.rs`: dedup and update in place, retention (5,000 items / 180 days; Lite 1,500 / 90 days, with no re-import churn), the `exploited` flag from `vuln_kev`, and per-source status.
- `job.rs`: a background job every 15 minutes.
  - Each source keeps its own refresh interval. After a failure it waits 1 h; a manual refresh waits 15 min.
  - Offline: the stored items and `last_ok` stay. A repeated error is logged as debug, so there is no warning storm.
  - `OMNIA_THREAT_NEWS=off` stops the job. Test runs never download.
  - **KEV is not downloaded twice.** The KEV source downloads through `vuln::feeds::refresh_one` only when the vulnerability database's copy is a day old and the vuln job is not running. It then turns `vuln_kev` into items.
- Routes, registered in `areas.rs` like `/api/security/` (COMMON, the security area):
  - `GET /api/threat-news`: filters `source`, `country`, `severity`, `since`, `until`, `exploited`; paging `limit` (default 50, max 200) and `offset`. Unknown values get 422. The answer includes `last_updated`.
  - `GET /api/threat-news/sources`: licence, attribution, status and retention for each source.
  - `PUT /api/threat-news/sources/:id` (Admin, audited): `{enabled}`.
  - `POST /api/threat-news/refresh` (Admin, audited): returns 202, or 409 when off or already running.
- `scope_rules.rs`: both GET routes are **FREE**. They hold public advisories and the registry, with no site data. B's routes, which read device data, are left for B to classify.
- `backend/deploy/THIRD_PARTY_FEEDS.md`: a licence table for every listed source, checked on each source's own site on 2026-11-06, and the sources left out with the reason.

### Licence decisions
- **Summary allowed:** CISA (public domain / CC0), NCSC UK (OGL v3), CERT-EU (CC BY 4.0), ACSC (CC BY 4.0, see open point), CCCS (GoC terms), EUVD (ENISA notice), GitHub Advisory DB (CC BY 4.0), SANS ISC (CC BY-NC-SA 4.0; use to protect your own network is allowed; summary feed only).
- **Title + link only:** BSI CERT-Bund (commercial use needs an agreement), CSIRT Italia / ACN (no reproduction without permission), JPCERT/CC (reproduction needs permission).
- **Left out:**
  - CERT-In: no feed, and reuse needs permission each time.
  - OSV.dev: licences differ per record (some are NC-ND), there is no news feed, and its package advisories are covered by GitHub.
  - abuse.ch MalwareBazaar: needs an Auth-Key and is for not-for-profit use only.
  - abuse.ch Feodo: an IP list, not news; it is already used by `threat_feeds.rs`.

## B. Matching and "attacks in progress" (`relevance.rs`, `attacks.rs`)

From PR #249 (`claude/s11-match`).

### What it adds
- `backend/src/threat_news/relevance.rs`: flags news items that touch the inventory. It does **not** add a second matcher. It reuses the session-8 vulnerability matcher:
  - `cve` match: a CVE the item cites (A's `threat_news_cves`) is a finding of a PC or SNMP device in `vuln_findings`. This includes CVEs listed as aliases of an OSV distribution advisory. Because the matcher checks versions, the device runs an affected version.
  - `product` match: a product the item names (CPE 2.3/2.2 or `vendor:product`) is a name that `vuln::identify` reads from the device's software list or firmware. This means the product is installed. It does not mean the installed version is affected.
  - Matches are stored in `threat_news_matches` (capped at 50,000 rows, 20,000 in Lite; newest items are kept). They are recomputed when the items or the matcher's results change, which is detected through a signature row in `threat_news_match_state` (stored per database). One computation runs at a time. Lists of matched devices come with severity, KEV flag and fixed version.
- `backend/src/threat_news/attacks.rs`: aggregates `Network_Threats` for the last 24 h and the last 7 days:
  - top attacked ports, from port-scan detector messages, SMB lateral movement and old row texts;
  - known malicious servers seen, from flow threat-feed hits and CTI matches;
  - malware findings and counts by type.
  It runs one query over an index (`idx_threats_updated`, created on first use), limited to 5,000 rows and reporting `truncated`. Labels are cut to a fixed length.
- `backend/src/threat_news/match_routes.rs`:
  - `GET /api/threat-news/relevant` (paged with `limit`/`offset`, max 200)
  - `GET /api/threat-news/:id/devices` (max 500 rows)
  - `GET /api/threat-news/attacks`
  All three are Read level; `route_levels.txt` is re-blessed.
- `relevance::touching(pool, lite, ids)` gives agent C (alerts) the unscoped set of items that touch any device.

### Scope decisions (session 10)
All three routes are **FILTERED**:
- `relevant`, `:id/devices`: a match's device address is either `endpoint_agents.last_ip` (PC) or `snmp_devices.ip` (SNMP). The address is narrowed with `Scope::by_ip`. A PC or SNMP device whose address is not an inventory device of the user's site is hidden from a Local user (fail closed). The `relevant` device counts are counted inside the scope as well.
- `attacks`: uses the same rule as `/api/security/threats` (`by_mac_or_ip` on the detection's source), so a Local user counts only detections that name one of their devices. Port scans from outside addresses are therefore network-wide data and are not shown to Local users.

## C. Alerts (e-mail / Telegram summary)

From PR #250 (`claude/s11-alerts`).

### What it does
- `backend/src/threat_news_alerts/` (new): a background job that sends **one summary** of threat news items through the **existing** channels only: e-mail via `notifier::send_report` (the report recipients), webhook and Telegram via `alert_channels::send_now` on each channel that is enabled and configured. No new sending path.
- **Which items:** exploited (CISA KEV, `NewsItem::exploited`) **or** with a **CVE match** on any device through agent B's matcher (`relevance::touching` with no scope, then only `via = 'cve'` rows: a product-only match says the product is installed, not that the version is affected — as the coordinator asked). Items published in the last 7 days.
- **Once per item:** `threat_news_alerted(item_id PK, sent_at)` (Rust-only, created on first use, pruned after 60 days; A's ids are AUTOINCREMENT so they are never reused). Items are claimed with `INSERT OR IGNORE` before sending; a failed delivery is logged and not retried (a broken channel never repeats the same items).
- **Modes:** `off` (default), `immediate` (job tick every 10 min, at most one summary per tick), `daily` (one summary a day from `daily_hour`, server local time, using `digest_schedule::due`; a missed hour runs later the same day; the day is marked even when nothing was sent).
- **Quiet:** nothing qualifying, or no channel ready → no message, nothing claimed (items wait for a channel within the 7-day window).
- **No channel min-severity filter:** like the e-mail reports, choosing a mode is the opt-in. Severity of the message: CRITICAL when an item is both exploited and relevant, else HIGH.
- **Audit by id:** `THREAT_NEWS_ALERT_SENT items=12,15 channels=email:sent,telegram:failed` in the security audit log; never titles. Settings changes: `THREAT_NEWS_ALERT_SETTINGS`; switching the summaries **off** raises `POLICY_CHANGED` like switching an alert channel off.
- **No injection:** feed titles/sources are cut to one line (control, bidi-override and zero-width characters become spaces), length-capped (title 200); Telegram is sent as plain text (no `parse_mode`, as today), the webhook as JSON; the e-mail escapes every feed value (`notifier::escape`), links only `https://` (else dropped) and escaped in the attribute; the subject is fixed text and a number. No device names, addresses or per-device counts leave Omnia.
- At most 25 items listed per summary, the rest counted ("... and N more in Omnia > Threat center").
- `OMNIA_THREAT_NEWS=off` (A's switch, reused) stops the job; test runs never start it.

### Routes
- `GET` / `POST /api/notifications/threat-news` `{mode: off|immediate|daily, daily_hour: 0-23}` — Admin for every method (existing `/api/notifications` rule in `access_control::ANY_METHOD`), area `settings` (existing `/api/notifications/` prefix in `areas.rs`), so **no scope rule** is needed (Admin only). The answer also carries the e-mail/webhook/Telegram channel states (`status_json`: configured/enabled/min_severity, nothing secret). `route_levels.txt` re-blessed.

### UI
- `frontend/js/views/threat_news_alerts_settings.js` (new, 100 lines): card "Threat news summaries" in Settings, under the webhook/Telegram card (Admin only, removed for others like the channel cards). Mode + daily hour + a line saying which channels would receive it, or that none would. Reuses the `alert-ext-*` CSS, no new CSS. Server values only through `.value`/`textContent`.
- **For agent D:** `window.OmniaThreatNewsAlerts.mount(element)` renders the same card into any container, so D's threat center settings page can show it too (optional).
- Locale keys `threatnews.alerts.*` (16) in IT/DE/EN/FR/ES, JSON regenerated.

## D. The "Threat center" view

Route `centro-minacce` (alias `threat-center`), in the menu next to "Vulnerabilities". The server puts
`/api/threat-news` in `COMMON` (`areas.rs`), so the view is in no client area either
(`core_session.js` unchanged): every logged-in user opens it; device lists are scope-filtered by
the server.

### Modules (`frontend/js/views/`, each under 500 lines)

| File | What it does |
|---|---|
| `threat_news_view.js` | The view: "last updated" line (or "downloads switched off" with `OMNIA_THREAT_NEWS=off`, "a source failed: last stored items" offline), filters (source, country, severity, from date, only already exploited), the list with the session 9 pager (`Omnia.pager`, 50 per page), badges "Touches my devices" / "Already exploited". Shared helpers on `Omnia.threatNews.view` (`safeLink`, `when`, `severityBadge`...). |
| `threat_news_detail.js` | Detail of one item: summary (or "title and link only" when the source's licence forbids summaries), the source's attribution line, CVEs and products named, link to the source, "Translate", matched devices. |
| `threat_news_attacks.js` | "Attacks in progress": most attacked ports and active malware servers seen, last 24 h / 7 days, from Omnia's own detections only. |
| `threat_news_sources.js` | Sources and licences (a collapsible panel of the view): licence text from the API, summary allowed or not, last download or error. Admins switch each source on/off and start a download, and get part C's summary settings card (`OmniaThreatNewsAlerts.mount`); others see it read-only. |
| `threat_news_translate.js` | "Translate" (below). |
| `threat_quarantine.js` | "Quarantined devices" (session 19l, below). |

Styles: `frontend/css/threat_news.css` (`tn-*` classes, no `style=""`). Locale keys: `threatnews.*`
in IT/DE/EN/FR/ES (JSON regenerated).

### API calls

| Call | Used for |
|---|---|
| `GET /api/threat-news?source=&country=&severity=&since=YYYY-MM-DD&exploited=true&limit=50&offset=` | the list (`{items, total, last_updated}`; each item also has `source_name`, `attribution`, `language`) |
| `GET /api/threat-news/sources` | `{sources, env_enabled, running, last_updated}`: filter choices, "last updated", the sources panel |
| `PUT /api/threat-news/sources/:id` `{enabled}` | Admin switch |
| `POST /api/threat-news/refresh` | Admin "Download now" (409 `env_off` / `running` get their own message) |
| `GET /api/threat-news/relevant?limit=&offset=` | items touching a device of the user's sites with `match: {cve, product}`: the badges (first 200) and the list with "only my devices" |
| `GET /api/threat-news/:id/devices` | matched devices in the detail, each with `via` (`cve` / `product`), version, fixed version, KEV (at most 500, scope-filtered) |
| `GET /api/threat-news/attacks` | the attacks panel: `{last_24h, last_7d, truncated, max_rows}`, each window with `top_ports`, `malware_servers`, `detections`, `malware_hits` |

### Quarantined devices

The panel lists `GET /api/security/quarantined` (area `COMMON`, filtered by the user's sites): IP,
device (name, MAC, vendor), since and by whom, reason, and whether the firewall was applied:
`firewall` (the drop rules are in this server's firewall), `recorded_only` (the quarantine is only
recorded: traffic is **not** blocked, because the firewall was unavailable at isolation time or is
unavailable now) or `unknown` (an isolation from before session 19l). The value is stored in
`Quarantined_Devices.enforcement` (column added lazily) when the device is isolated. Admins get
**Unblock**: after a confirmation it posts `POST /api/security/threats/unblock` `{ip, mac}`, which
removes the drop rules and the quarantine row and writes `device_unblocked` to the audit log. The
panel stays reachable after "Applica Mitigazione" or after the alert was closed.

### "Touches my devices" versus "product present"

A CVE match is the strong signal: the session 8 matcher checked the version, so the device runs an
affected version. Only `match.cve` gets the "Touches my devices" badge (and "Affected: CVE-..." in
the detail, with the fixed version when known). A product-only match means the product is
installed and its version was not checked against the item: it is labelled "Product present",
in a weaker colour, with a hint saying so. The "only my devices" filter lists `/relevant`; the other
filters do not apply there.

### Feed text is attacker data

- Every item field (title, summary, source, CVE, product, device name, address, licence text) goes
  through `escapeHTML` before it reaches HTML; the reviewed helper calls are listed in
  `backend/tests/test_html_escaping_allowlist.json`.
- A link is shown only when it parses as an absolute `https:` URL (`safeLink`); anything else
  (`http:`, `javascript:`, `data:`, relative) is dropped. Links open in a new tab with
  `rel="noopener noreferrer"`.
- The severity CSS class comes only from the fixed list critical/high/medium/low.

### "Translate"

The source language is the item's `language` (ISO 639-1 from the source registry, English when
missing or malformed); the button is hidden when it equals the UI language.

1. When the browser has the built-in Translator API (`'Translator' in self`) and offers that pair, the title and summary are translated in the page by the browser on this
   machine; a note says nothing left the machine. The result is set with `textContent`.
2. Otherwise (no API, pair unavailable, or an error) a confirm dialog says that the title and summary
   will be sent to Google Translate in a new tab and that the text leaves the machine. Only after
   "Send and translate" does Omnia open `https://translate.google.com/?sl=<item>&tl=<ui>&text=...`
   (at most 1,500 characters) with `noopener,noreferrer`. Cancel sends nothing.

### Tests

- `node backend/tests/test_threat_news_ui.js`: https-only links, escaped badges, local translation
  without dialog or external tab, the confirm dialog before any external tab (cancel opens nothing),
  `noopener,noreferrer`, fallback when the API lacks the language pair.
- `node backend/tests/test_security_accounts_ui.js` (session 19l): quarantined devices escaped,
  the firewall badge, "Unblock" only for Admins, after a confirmation, with `{ip, mac}`;
  `cargo test --test security_accounts_19l` covers the list's `enforcement` and `device_unblocked`.
- The usual node checks: `test_html_escaping`, `test_i18n_unused_keys`, `test_i18n_key_parity`,
  `test_js_globals_budget` (`threat_news_view.js`: 1, `renderThreatNewsView`),
  `test_frontend_handlers_resolve`, `test_no_password_inputs`, `test_frontend_api_paths`,
  `verify_js_file_limits`.
