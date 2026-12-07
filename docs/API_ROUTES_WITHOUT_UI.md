# API routes without a screen

Decision of session 6 (open point of PR #210): these routes have no caller in the frontend.
They are **kept** as API surface for agents, tools, scripts and future screens. The level is the
minimum role from `backend/tests/route_levels.txt` (`Read` < `Operational` < `Management` < `Admin`).
Session 6b removed the routes that needed a model or the commercial licence (`/api/licensing/*`,
embeddings and semantic search, voice input/output): they answer the unknown-route 404 now.

## Test hooks: only in test runs

These three exist only to drive the tests. Outside a test run (`threats::is_test_env()`: pytest or
`OMNIA_TESTING=1`) they answer `404 {"detail":"Not Found"}` like an unknown route, after the usual
access checks.

| Route | Purpose | Level |
|---|---|---|
| `POST /api/security/simulate-threat` | Records a fake threat to test alerts, autopilot and quarantine flows | Admin |
| `POST /api/security/simulate-scheduled-scan-complete` | Broadcasts a fake "scheduled scan completed" event | Admin |
| `POST /api/ai/test-proactive-alert` | Broadcasts a fake proactive voice alert | Admin |

## Kept as API

| Route | Purpose | Level |
|---|---|---|
| `DELETE /api/departments/:name` | Deletes a department | Management |
| `PUT /api/it-assets/access-points/*mac_ap` | Edits an access point | Management |
| `DELETE /api/it-assets/access-points/*mac_ap` | Deletes an access point | Management |
| `POST /api/it-assets/telemetry` | Telemetry from an on-device agent or AP controller (signal, AP, state) | Admin |
| `POST /api/fleet/pinger/run` | Runs one forced ping cycle now | Admin |
| `GET /api/fleet/hardware-discovery-log` | Log of devices found by the scanner | Read |
| `GET /api/fleet/evaluations/pdf` | Fleet evaluations PDF (same as the `reports/` path) | Read |
| `GET /api/reports/fleet/evaluations/pdf` | Fleet evaluations PDF | Read |
| `GET /api/reports/fleet/inventory/pdf` | Inventory PDF (the screen uses `/api/fleet/inventory/export/pdf`) | Read |
| `POST /api/reports/security/nis2/pdf` | NIS2 security report PDF | Management |
| `GET /api/printers/pairing/:terminal_identifier` | Printer paired with a terminal | Read |
| `POST /api/printers/pairing` | Pairs a terminal with a printer | Operational |
| `POST /api/printers/network-print` | Sends a print job to a network printer | Operational |
| `GET /api/printers/jobs/recent` | Recent print jobs | Read |
| `GET /api/crawler/stats` | Knowledge-base crawler statistics | Read |
| `GET /api/security/anomalies` | Anomalies found by the anomaly detector | Read |
| `GET /api/security/score` | Security score | Read |
| `GET /api/system/database/backup` | Downloads a database backup | Admin |
| `GET /api/system/cache/status` | State of the response cache (its Settings card was removed in session 19l) | Read |
| `POST /api/system/cache/clear` | Empties the response cache | Admin |
| `POST /api/anomaly/baseline/relearn` | Restarts the anomaly baseline learning | Admin |
| `GET /api/ai/guardrails/status` | AI guardrails configuration | Read |
| `GET /api/ai/incident/reports` | AI incident reports | Read |
| `GET /api/ai/netops/compliance` | AI network compliance check | Read |
| `GET /api/ai/predictive-threat-score` | Predictive threat score | Read |
| `POST /api/ai/agents/train-and-level` | Trains the AI agents and updates their level | Admin |
| `POST /api/ai/tools/quarantine` | AI tool: quarantines a device | Admin |
| `POST /api/ai/tools/reset-printer` | AI tool: resets a printer | Admin |
| `POST /api/ai/tools/wake-on-lan` | AI tool: wakes a device (Wake-on-LAN) | Admin |
