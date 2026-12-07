# Omnia-Network

Industrial hardware, fleet and network monitoring platform. See `README.md` for the folder map.
Community open-source project under AGPL-3.0: nothing is sold, there are no licence tiers and every install has every feature. Omnia works with fixed rules: no local AI (language/embedding model, Ollama) and no voice.

## Architecture
- **Backend:** Rust (axum) in `backend/`, one binary, port 8000. It serves the API, WebSocket, `frontend/` and the background jobs (calendar scheduler, network monitor, anomaly detector, startup tasks). The Python/FastAPI backend is gone and nothing is forwarded to another backend: an unknown `/api/...` path is a 404 JSON.
- **Frontend:** vanilla JS SPA in `frontend/`, served by the Rust binary at `/`. Modules are loaded in order by `frontend/app.js`; API calls use relative `/api/...` URLs.
- **Database:** SQLite at `data/omnia_database.db` (not in Git); the Rust binary owns the schema.
- **Python that remains:** standalone scripts that talk to the API over HTTP in `backend/tools/` (`omnia_server_agent.py`, `edge_probe/`, notifiers), see `backend/tools/requirements.txt`. Deployment files (service unit, Docker, start scripts, backup) are in `backend/deploy/`, tests in `backend/tests/` (Rust integration tests and pytest side by side).

## Commands
```bash
./backend/deploy/run_dev.sh                 # dev server: rebuilds and restarts on every save (stops omnia-gateway.service on :8000 meanwhile)
cd backend && cargo test        # Rust tests (src/ and backend/tests/*.rs)
python -m pytest backend/tests -q -p no:cacheprovider   # drives the binary, replays recorded answers of the old Python backend
./backend/target/release/omnia_backend_rust reset-admin   # administrator recovery
npm --prefix backend/tools run check:limits # JS module size limit
```

## Rules
- Source code, identifiers, comments and logs in English; user-facing text goes through `frontend/js/locales/` (IT, DE, EN, FR, ES).
- Priority: Security > Data integrity > Performance > Aesthetics.
- RAM budget: the app must run on machines with 2 GB of RAM (OS + browser + server). Measured on a release build (2026-11-04, RSS): ~27 MB idle, ~75 MB in normal work with PDF reports, ~250 MB once the malware engine has compiled its YARA rules; keep the server under 300 MB peak (systemd: `MemoryHigh=320M`, `MemoryMax=384M`). Load heavy parts lazily, release them when idle and respect `OMNIA_PROFILE=lite` (`Settings.lite`, an opt-in low-memory mode: smaller malware hash list, anomaly detector on statistics only). Do not add AI models.
- **No browser may save an Omnia password.** Never use `type="password"` (Chrome offers to save any field that ever was one, `autocomplete="off"` is ignored): secret fields are `type="text" class="omnia-secret" autocomplete="off" spellcheck="false"`, masked by CSS. The frozen `login.html` field is swapped at runtime by `frontend/js/login_password_shield.js`. Checked by `node backend/tests/test_no_password_inputs.js`.
- Never inject server or scan data into HTML without escaping (scanned devices control titles, banners, certificates).
- `data/`, `models/`, `.env` and `logs/` stay out of Git.
- Files the binary reads by path (relative to the repository root): `backend/tools/omnia_server_agent.py` (served at `/api/server/agent/script`). Move it only together with `server_monitor_routes.rs`. Likewise `backend/deploy/config/guardrails` (reported by `guardrails.rs`), `backend/rules/yara/` (YARA rules of `malware_engine.rs`), `backend/rules/snmp_templates/` (SNMP templates and their `MANIFEST.sha256`, `snmp/templates.rs`) and the `frontend/` folder (`WEB_DIR` in `config.rs`). The runtime folders `data/`, `logs/` and `.env` stay in the project root (`OMNIA_PROJECT_ROOT`); an old `models/` folder there is no longer read.
