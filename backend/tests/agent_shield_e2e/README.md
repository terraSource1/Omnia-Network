# Agent Shield end-to-end smoke kit

`run_e2e.py` drives a real Omnia server through the Agent Shield API, the same way the web UI does.
It creates a managed agent from `sample_agent/`, runs it in the sandbox and checks what the agent
can and cannot do. Then it approves a guard request, kills the agent, checks that its processes are
gone and that the audit chain is intact, and deletes the agent. It prints a PASS/FAIL table and
exits with 1 if any check fails, or 2 if it refuses to start.

Run it only against a throwaway **test** server, never the live service on port 8000. The driver
refuses port 8000, refuses a project root that is a Git checkout, and reads the credentials only
from the environment.

Requirements:
- Linux with Landlock ABI 6 and seccomp (see `GET /api/agent-shield/host-support`);
- `python3` in `/usr/bin` or `/usr/local/bin`;
- internet access to `example.org` and `example.com` (port 443);
- a release build of the integration worktree (`backend/target/release/omnia_backend_rust`).

## 1. Start a throwaway test server

Run these from the integration worktree. Everything the server writes goes to a temporary root
(database, `data/shield/`, signing key, `.env`). `frontend/` and `backend/` are symlinked
read-only from the worktree because the binary reads them from its project root.

```bash
WT=$(pwd)                                   # the integration worktree
ROOT=$(mktemp -d /tmp/omnia-e2e.XXXXXX)
mkdir -p "$ROOT/data" "$ROOT/logs"
ln -s "$WT/frontend" "$ROOT/frontend"
ln -s "$WT/backend"  "$ROOT/backend"

export OMNIA_PROJECT_ROOT="$ROOT"
export DB_PATH="$ROOT/data/omnia_e2e.db"
export OMNIA_GATEWAY_ADDR=127.0.0.1:8899     # never 8000
export OMNIA_SHIELD_PROXY_PORT=8891          # agent proxy; keeps 8790 free for a real install
export OMNIA_TESTING=1                       # admin 2FA policy off, as in the pytest suite
# quiet background jobs, as backend/tests/conftest.py does (the Agent Shield parts stay on)
for job in CALENDAR_SCHEDULER DIGESTS ANOMALY_DETECTOR STARTUP_TASKS METRICS VULN ENDPOINT_AGENTS \
           WINRM LOGS SYSLOG WAZUH FILE_INSPECT NIS2_REMINDERS SUPPLIER_REMINDERS RESTORE_TEST \
           SHIELD_EXPIRY SHIELD_VERIFY SHIELD_WATCH; do export OMNIA_$job=off; done
export NETWORK_MONITOR_ENABLED=false

# test administrator (prompts for the password; never put it on the command line)
"$WT/backend/target/release/omnia_backend_rust" reset-admin -u e2e-admin --db-path "$DB_PATH"

"$WT/backend/target/release/omnia_backend_rust" > "$ROOT/logs/server.log" 2>&1 &
SERVER_PID=$!
curl -s http://127.0.0.1:8899/api/status     # wait until it answers
```

The `OMNIA_SHIELD_*` switches above stop the older Omnia Shield jobs (virtual patches). They are not
part of Agent Shield.

## 2. Run the kit

```bash
export OMNIA_E2E_USER=e2e-admin
read -r -s -p "test admin password: " OMNIA_E2E_PASSWORD; echo; export OMNIA_E2E_PASSWORD
# optional broker check: an https echo endpoint that returns the request headers
# export OMNIA_E2E_UPSTREAM_URL=https://postman-echo.com

python3 "$WT/backend/tests/agent_shield_e2e/run_e2e.py" \
    --url http://127.0.0.1:8899 --project-root "$ROOT" --server-pid "$SERVER_PID"
```

`--timeout` (default 120 s) is how long the driver waits for the probe lines in the run log.

If login reports that 2FA blocks the admin, restart the server with `OMNIA_TESTING=1` set.

## 3. Clean up

```bash
kill "$SERVER_PID"
unset OMNIA_E2E_PASSWORD
rm -r "$ROOT"      # the temporary root only; the symlinks point into the worktree, rm -r does not follow them
```

## What is checked

| Area | Expectation |
|---|---|
| host-support | `supported: true` (otherwise the run checks are skipped and the result is FAIL) |
| inventory, vault | create a managed agent (201), upload the zip (201), delete it at the end |
| policy | egress `example.org:443`, tool rule `e2e.auto` = `auto`, optional upstream (secret never returned) |
| sandbox | reading a canary file in `data/`, writing outside `$HOME`, TCP to 127.0.0.1:8000 and to the server port, and `kill(server_pid, 0)` all fail with EACCES/EPERM; a UDP socket is refused |
| egress proxy | `https://example.org/` gets an answer through `HTTPS_PROXY`; the tunnel to `https://example.com/` is refused |
| guard | `e2e.auto` gives allow; `e2e.unruled` gives pending (`no_rule`); a text with "ignore all previous instructions" gives pending (`injection_suspected`) with the flag `ignore_instructions`; one pending request is approved |
| broker | `GET $OMNIA_SHIELD_URL/u/echo/get` returns 200 (only when `OMNIA_E2E_UPSTREAM_URL` is set) |
| environment | the agent sees only the run variables (names only, never values) |
| kill | answer `killed`, agent `status: killed`, no process left with the run marker (the agent also spawns a child process), and a killed agent cannot start |
| audit | at least one `egress_denied` row for the agent; `GET /api/agent-shield/audit/verify` gives `intact: true` |

The sample agent prints one JSON line per probe (`{"probe": ..., "ok": ...}`), then `{"probe": "done"}`,
and sleeps until it is killed (its `max_runtime_min` is 15 in case the driver dies). Its targets come from
`probe_targets.json`, which the driver writes into the zip at run time.
