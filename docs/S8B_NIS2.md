# Session 8b — Omnia NIS2 operativa

Omnia never sends anything to CSIRT Italia, the BSI or any other authority: it builds drafts,
counts down deadlines, reminds people through the existing alert channels and keeps the history
as evidence. The company sends the notifications. Omnia never says "compliant": the compliance
pack shows evidence found or missing.

Each part below is written by the agent that built it.

## A — Incidents and country profiles

Code: `backend/src/nis2/`. Tables `nis2_incidents`, `nis2_incident_events` (history, max 500 per incident),
`nis2_reminders_sent`, created on first use. Max 2000 incidents (the oldest closed one makes room, else 409).
No delete: the history is evidence. All routes Admin-only (reads included), area `settings`, audited by id.

- Country profiles are data: `backend/rules/nis2_countries/IT.json`, `DE.json`, each with `sources`, the date
  checked (2026-11-05) and a `verified` flag per rule.
- Deadlines from `confirmed_at` (awareness): early warning 24 h, notification 72 h; final report one month
  after the notification is marked sent (shown as provisional until then).
- Reminders (`OMNIA_NIS2_REMINDERS=off` stops them): once "due soon" and once "overdue" per stage, through
  the existing alert channels, with incident number, stage and time only.
- Open: EUR-Lex could not be fetched (EU deadlines checked through the national laws); the ACN FAQ wording on
  the 72 h start differs from D.Lgs. 138/2024 art. 25 (Omnia follows the decree); DE progress-report cadence
  is marked unverified.

## B — Drafts and incident UI

Code: `backend/src/nis2_drafts/`, views `nis2_view.js`, `nis2_wizard.js`, `nis2_draft.js`, `css/nis2.css`.
One draft per stage, fields per Directive (EU) 2022/2555 art. 23(4), prefilled from linked threats, the
devices they name and the operations log in the incident window (attacker data: control characters removed,
200 characters per text, 50 entries per list). Only edited fields are stored (`nis2_drafts`). Export as PDF
and plain text in 5 languages, with the authority, provision, deadline and sources from the country profile.
Omnia never sends a draft. Not covered: intermediate/progress report drafts.

## C — Scheduled backup restore test

Code: `backend/src/restore_test/`, panel `restore_test_panel.js` in Settings → System. Admin switch
`restore_test_enabled` (off by default), default Sunday 03:00; `OMNIA_RESTORE_TEST=off` stops the job. The
newest `.db`/`.zip` backup is restored into `data/restore_test_tmp/` (never the live DB), checked with
`PRAGMA integrity_check`, the restore schema check and a row count of every table, then deleted. Refused when
free disk < 2× the larger DB. Holds `BACKUP_LOCK`. Results in `restore_tests` (newest 200), failures alert
as `BACKUP_RESTORE_TEST_FAILED`, and the newest result feeds the ACN pack evidence.

## C2 — Nightly automatic backup (session 19l)

Code: `backend/src/auto_backup/` (job and `GET /api/system/backup/auto`, `PUT /api/system/backup/auto/settings`,
both Admin), panel `auto_backup_panel.js` in Settings → System, above the restore test. On by default: every
day at 02:30 local time (or as soon as the server runs again that day) it writes a full zip backup through the
manual backup code (`backup_routes::create`, same `BACKUP_LOCK`) as `data/backups/omnia_auto_full_YYYYMMDD_HHMMSS.zip`
and keeps the newest 7 of those (1–30). Retention deletes only files with that exact name pattern and their
`.meta.json`: manual backups, uploads and any other file are never touched. Settings `auto_backup_enabled`,
`auto_backup_hour`, `auto_backup_minute`, `auto_backup_keep`; `OMNIA_AUTO_BACKUP=off` stops the job, and in a
test run it is off unless `OMNIA_AUTO_BACKUP=on`. Each run is in the audit chain (`backup_created` /
`backup_failed`); a failure alerts as `AUTOMATIC_BACKUP_FAILED`. The copy feeds the compliance evidence "Last
backup" and is what the restore test and the Server page's restore rehearsal pick up.

## D — Supplier register

NIS2 Directive (EU) 2022/2555, art. 21(2)(d) asks for "supply chain security, including
security-related aspects concerning the relationships between each entity and its direct
suppliers or service providers"; Italy transposes it in D.Lgs. 138/2024, art. 24.

- Directive (EU) 2022/2555: https://eur-lex.europa.eu/eli/dir/2022/2555/oj
- D.Lgs. 138/2024: https://www.normattiva.it/uri-res/N2Ls?urn:nir:stato:decreto.legislativo:2024-09-04;138

The law asks for the measure; it does not define a scoring method. The risk rules below are
Omnia's own fixed rules, written down so that anyone can recompute a level by hand. They are an
aid to the assessment, not a legal classification.

### What is recorded

Table `suppliers` (Rust-only, created on first use of `/api/suppliers`): name, service, contact,
notes, access type (`none`, `onsite`, `remote`, `both`), access level to systems (`none`, `read`,
`user`, `admin`), data the supplier can reach (`none`, `internal`, `personal`, `sensitive`), five
contract clauses (security requirements, incident notification, right to audit, data location,
subcontractors), last assessment date, next review date, optional risk override (level, reason,
who, when).

### Risk rules (`backend/src/suppliers/risk.rs`)

| Rule | Points |
| --- | --- |
| Access level to systems | none 0, read 1, user 2, admin (privileged) 3 |
| Access type | none 0, on-site 1, remote 1, remote and on-site 2 |
| Data the supplier can reach | none 0, internal 1, personal 2, sensitive 3 |
| Each missing contract clause | 1 — only when the supplier has some access (one of the three rows above > 0) |
| Assessment out of date | 1 — no last assessment, last assessment older than 365 days, or next review date passed |

Level from the total: 0–3 **low**, 4–6 **medium**, 7–9 **high**, 10 or more **critical**
(maximum 14).

An Admin may set the level by hand (`PUT /api/suppliers/:id/override`, reason of 3 to 500
characters required). The computed level and its points stay visible beside the override, in the
UI and in the CSV.

### Access and privacy

- Every `/api/suppliers*` route is Admin only, reads included (`access_control::ANY_METHOD`), area
  `settings`. The contact may be personal data.
- Every change is written to `logs/security_audit.log` (`SUPPLIER_CREATED`, `SUPPLIER_UPDATED`,
  `SUPPLIER_RISK_OVERRIDE`, `SUPPLIER_DELETED`, `SUPPLIER_EXPORT`) with the supplier id and the
  user, never the name or the contact.
- Text fields are length-capped (name 120, service 200, contact 200, notes 2000, reason 500) and
  refuse control characters; the UI escapes every value.
- At most 2000 suppliers (1000 under `OMNIA_PROFILE=lite`).

### CSV export

`GET /api/suppliers/export.csv`: UTF-8 with BOM, one row per supplier, column names in English
(`id`, `name`, ..., `risk_score`, `risk_computed`, `risk_level`, `override_level`, ...). A cell
that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading `'` so spreadsheets
show it as text (CSV formula injection).

### Reminders

Job `suppliers::reminders`, every 6 hours (first check 5 minutes after start), through the
existing alert channels (e-mail, webhook, Telegram; each channel's minimum severity applies),
event `SUPPLIER_REVIEW_DUE`:

- 30 days or less before the next review: one reminder, severity MEDIUM;
- review date passed: one reminder, severity HIGH.

Each is sent once per review date; changing the date starts over. At most 10 reminders per pass
(the channels drop more than 20 alerts a minute). The message names the supplier, the date and
the level, never the contact. The job never creates the table.
Switch: `OMNIA_SUPPLIER_REMINDERS=off` (set in `backend/tests/conftest.py`).

### Compliance pack

Evidence item `suppliers` (`compliance/evidence.rs`): found when the register lists at least one
supplier, each has a last assessment and none is past its review date. Facts are counts only
(suppliers, high or critical, review overdue, never assessed, missing clauses). It backs:

- NIS2: D.Lgs. 138/2024 art. 24 — Dir. (UE) 2022/2555 art. 21(2)(d), "Supply-chain security";
- ISO/IEC 27001:2022 Annex A 5.19 (information security in supplier relationships);
- ACN inspection pack: one section "Supply-chain security".

### UI

`frontend/js/views/suppliers_view.js` (list, points, override shown with its reason, CSV link)
and `suppliers_form.js` (add/edit, override), mounted in the compliance view for Admins only.
Texts in IT/DE/EN/FR/ES under `suppliers.*`.
