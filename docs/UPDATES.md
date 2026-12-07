# Omnia updates: new versions, malware rules and weekly cleanup

Omnia can tell an administrator when a new version is published, check that it really comes from the
Omnia project, and install it **only when the administrator clicks Install**. Before installing it saves
a copy of the database and keeps the current version; if the new version does not start correctly,
Omnia goes back to the previous version and the saved database by itself.

Two related jobs live on the same page:

- **Malware rules**: once a month the YARA rules arrive as one signed package.
- **Weekly cleanup**: old data Omnia no longer needs is deleted so the database and folders stay small.

A server **without internet** gets all of this by hand: the files are carried on a USB stick and
imported on the same page (**Import from file**, see below), with the same checks as online.

Where: **Settings → Updates**, for Administrators (and IT Managers, who have the same level). Other
users do not see the tab and the page sends no request for them; every `/api/updates/` route is
Admin-only on the server, reads included. When a newer version is known, a small **New version**
badge appears in the top bar for administrators (red for a security update).

Code: `backend/src/updates/` (`check.rs`, `apply.rs`, `routes.rs`, `rules_bundle.rs`, with the shared
`signing.rs`, `manifest.rs`, `http.rs`, `releases.rs`, `db.rs`), `backend/src/housekeeping.rs`,
`backend/deploy/omnia-update-guard.sh`. UI: `frontend/js/views/updates_*.js`, `frontend/css/updates.css`.
How releases are built and signed: `docs/RELEASING.md`.

## Privacy

- Omnia only talks to GitHub: `api.github.com` for the list of releases, `github.com`,
  `objects.githubusercontent.com` and `release-assets.githubusercontent.com` for the files. No other
  host is contacted, every request is HTTPS, and every redirect is checked against this list.
- Nothing about the installation is sent: no id, no statistics, no cookies. The only header is the
  generic `User-Agent: Omnia-Network/<version> update-check`.
- The daily check can be switched off (see below). With the check off, Omnia contacts nobody for
  updates; **Check now** still works when you click it.

## How a new version is found

- Once a day (the first time 10 minutes after Omnia starts) Omnia reads the list of releases of the
  Omnia repository on GitHub.
- **Channel**: *Stable* (recommended) only looks at normal releases; *Beta* also looks at test
  versions (GitHub "pre-releases"), which may contain errors.
- When a release is newer than the running version, Omnia downloads its small description file
  (`omnia-manifest.json`) and its signature (`omnia-manifest.json.sig`).
- The signature is checked **before** the file is even read: it must be a valid Ed25519 signature made
  with the Omnia release key, whose public half is built into Omnia. A file that is not signed, or was
  changed after signing, is refused (`bad_signature`).
- The description must then be complete and match the release (same version as the tag, valid
  channel, notes in all five languages, one package per platform with its SHA-256 checksum and size).
  Otherwise it is ignored (`bad_manifest`).
- The page shows the new version, its release notes in your language (as plain text), the download
  size and, for a **security release**, a red notice at the top. A security release also raises one
  notice in the threat centre ("Omnia: security update available", once per version).

## Download and check

**Download and check** downloads the package for this system (`omnia-<version>-<platform>.zip`) into
`data/updates/downloads/`:

- Free disk space of at least three times the package size is required (`disk_full`).
- The size and the SHA-256 checksum must equal the ones in the signed description; otherwise the file
  is deleted (`bad_checksum`).
- The package is unpacked into `data/updates/staging/<version>/`. Only the files a package may contain
  are accepted (the program, `frontend/`, `backend/rules/`, the server agent script and the guardrails
  configuration); names with `..`, absolute paths and links are refused, and the unpacked size is capped.

Nothing in the running installation changes during this step. When it is done the page says the
version is **ready to install**.

## Install

**Install** asks for a confirmation that explains what happens, then:

1. A copy of the database is made with SQLite's backup function into
   `data/backups/pre_update_<from>_to_<to>_<date>.db` and checked (`integrity_check`).
2. The current program files are moved to `data/updates/previous/<from>/`, the new ones are moved in.
3. The install state is written to `data/updates/state` (plain `key=value` lines).
4. Omnia stops by itself about two seconds later; the service manager starts it again on the new version.

During the restart (usually 1–2 minutes) nobody can use Omnia and monitoring pauses. The page waits
for Omnia to answer again and reloads by itself. `data/`, `logs/` and `.env` are never part of a
package and are never touched.

## Health check and automatic rollback

- When the new version starts, it waits until it has answered its own status request and opened the
  database, then waits another 60 seconds and marks the update **healthy** (history: *Done*).
- If the new version does not come up, the service manager keeps restarting it. Before each start,
  the guard script `backend/deploy/omnia-update-guard.sh` (run by systemd as `ExecStartPre=`) counts the
  attempts. After three failed starts it puts back the previous program files from
  `data/updates/previous/<from>/` and the database copy made before the update, and records the state
  *rolled back*.
- The previous version then starts. The Updates page shows a red banner ("the update did not work:
  Omnia went back to the previous version") until an administrator clicks **OK**, and the threat
  centre gets a notice ("Omnia: update undone, previous version put back"). Changes made during
  the few minutes of the attempt may be missing, because the database copy is from just before it.
- The last two previous versions are kept in `data/updates/previous/`.

## When Omnia cannot replace itself

Omnia installs a version itself only where it can be restarted safely: on Linux under systemd (or
with `OMNIA_SELF_UPDATE=on` when another service manager restarts it), running from the project
folder (not a system package), with write access to its own files, and not inside Docker. Otherwise
the page shows the steps to do by hand, with one of these reasons:

| Reason | What to do |
|---|---|
| `docker` | Get the files of the new version, then in `backend/deploy/` run `docker compose build` and `docker compose up -d`. The data folder is mounted into the container and stays as it is. |
| `windows_service` | Make a backup (Settings → System), stop the `Omnia` service, copy the files of the Windows package of the new version over the program files, start the service again. |
| `not_writable` | The user that runs Omnia cannot write to the program files. Give it write permission on them, or install the new version by hand. |
| `no_service_manager` | Omnia was not started by a service manager that can restart it. Run Omnia as a service (`backend/deploy/README-platforms.md`), or install the new version by hand. |
| `system_package` | The running program is not the one in the project folder: a system package (for example the `.deb` in `/opt/omnia/bin`) or a build in a source checkout. With a package, install the new version of the package; with a checkout, run `git pull`, rebuild (`cargo build --release`) and restart the service. |

For every manual update: make a backup first (Settings → System or `backend/deploy/backup_database.sh`),
then replace the program files, never `data/`, `logs/` or `.env`.

## Malware rules

- New YARA rules are published once a month as one release `rules-<YYYY.MM>` with a signed description
  and one signed package `omnia-rules-<YYYY.MM>.bundle`.
- The package is one file in Omnia's own format with its content masked, so no rule text sits on disk
  as plain text. The masking is **not** a secret or a protection: it only stops antivirus programs from
  flagging the rule files as malware. Authenticity comes from the signature.
- With **Update the malware rules automatically** on (the default), the daily check installs a new
  package when its signatures, size and checksum are right and its rules compile; a package that does
  not compile is refused and the current rules stay. The rules are data only: no program is replaced
  and Omnia does not restart.
- The installed package is `data/rules/current.bundle` (the previous one is kept as
  `previous.bundle`). Its signature is checked every time it is loaded. Without a valid package the
  malware engine uses the rules built into this version (`backend/rules/yara/`).
- The Updates page shows the rules version, the install date, the source (signed package or built-in
  rules) and whether the signature was verified.

## Servers without internet: import from a file

A server that cannot reach GitHub is updated by hand. The files are downloaded on any computer that
is connected (or TerraSource prepares them), carried on a USB stick and uploaded in **Settings →
Updates → Import from file**. That section has four parts; click a title to open it:

1. **New version from file**
2. **Malware rules from file**
3. **Vulnerability lists from file**
4. **Customisation packs**

Every file is sent as it is (no form, no conversion) and the page shows the upload progress, then
"Omnia is checking it". The server writes the upload to `data/updates/downloads/` (or `data/vuln/`)
with a size limit, never keeps it in memory, and **deletes it after the import, also when it is
refused**. Only one import or update runs at a time (`busy`).

### New version, step by step

On the connected computer:

1. Open the Omnia releases page on GitHub and pick the version you want (it must be newer than the
   one installed: the Updates page shows the installed version and the **System**, for example
   `linux-x86_64`).
2. Download the one file `omnia-update-<version>-<system>.tar` whose system matches. Nothing else is
   needed: the file already holds the signed description (`omnia-manifest.json`), its signature
   (`omnia-manifest.json.sig`) and the package.
3. Copy it to a USB stick.

On the Omnia server (from a browser that can open Omnia):

4. Make sure there is free disk space of about three times the package size.
5. Settings → Updates → **Import from file** → **New version from file** → **Choose file…**, pick the
   `.tar` from the stick, then **Import**.
6. Omnia checks, in this order: the signature of the description (with the key built into Omnia; an
   unsigned or changed file is always refused), that the version is valid and **newer** than the
   installed one, that it is for this system, and the size and SHA-256 checksum of the package. Then
   it unpacks the package into `data/updates/staging/<version>/`, exactly like a download.
7. The page says the version is **ready to install** and shows **Install version …**. From here it is
   the normal install: confirmation, database copy, restart, health check and automatic rollback
   (see [Install](#install)). The history marks the row "from file".

An older version is never imported (`not_newer`): going back is only done by hand (see
[Going back by hand](#going-back-by-hand)). Where Omnia cannot replace itself (Docker, Windows
service, system package…) the part says so and the update is done by hand as described in
[When Omnia cannot replace itself](#when-omnia-cannot-replace-itself).

### Malware rules from a file

1. On the connected computer, download `omnia-rules-<YYYY.MM>.tar` from the rules release of that
   month (`rules-<YYYY.MM>`) on the Omnia releases page. It holds the signed rules package and its
   signature.
2. Settings → Updates → Import from file → **Malware rules from file** → choose the file → **Import**.
3. Omnia runs the same checks as the automatic update: signature, format, no older rules than the
   installed ones (`not_newer`), and the rules must compile. Then it installs them the same way; Omnia
   does not restart. The **Malware rules** panel shows the new version.

Do this once a month to keep an offline server recognising new threats.

### Vulnerability lists from a file

Omnia compares the software it finds with public vulnerability lists. Offline, each list is
downloaded on the connected computer from its official address and imported in **Vulnerability lists
from file**, one row per list:

| List | Official file | Checksum file |
|---|---|---|
| CISA KEV (exploited in the wild) | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | — |
| NVD, latest changes | `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz` | `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.meta` |
| NVD, one year | `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<year>.json.gz` | `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<year>.meta` |
| OSV, AlmaLinux | `https://storage.googleapis.com/osv-vulnerabilities/AlmaLinux/all.zip` | — |
| OSV, Rocky Linux | `https://storage.googleapis.com/osv-vulnerabilities/Rocky%20Linux/all.zip` | — |
| OSV, Alpine | `https://storage.googleapis.com/osv-vulnerabilities/Alpine/all.zip` | — |

- These files are **not signed** by the people who publish them. Omnia checks their format and size
  only, with the same limits as the automatic download.
- For the NVD files, also download the `.meta` file next to the list and choose it in the same row:
  the page sends it first and Omnia checks the SHA-256 of the list against it. Without it the import
  still works, but the page says the file **could not be verified**.
- After each import the row shows "Imported by hand on …", and Omnia compares the lists with the
  inventory again.

### Customisation packs

If your organisation asks TerraSource for changes, they arrive in one of two ways:

- **New functions** go into Omnia itself and reach everybody with the normal update. There is never a
  separate version for one customer.
- **Your own customisations** arrive as a **customisation pack**: a file `<name>.omnia-pack` signed by
  TerraSource. A pack holds **data, never programs**: your logo and colours, a sector template made
  for you, recognition of a particular device (rules, SNMP templates), prepared settings. It cannot
  hold users, passwords, tokens or security switches.

To install one: Settings → Updates → Import from file → **Customisation packs** → choose the file
(at most 10 MB) → **Import**. Omnia checks the TerraSource signature first, then every entry; one
entry that is not allowed refuses the whole pack (`pack_entry_not_allowed`), and an older version of
a pack already installed is refused (`not_newer`). The pack is kept under `data/packs/`, so no update
of Omnia removes it; the logo and colours live in `data/branding/`.

The same part lists the installed packs (name, version, date, what each brought). **Remove** asks for
a confirmation that lists what goes away, then removes the pack and what it brought.

**Installation key.** A pack made only for your organisation can also be **encrypted for this
installation**, so it is useless on any other Omnia. Click **Show installation key**, then send
TerraSource the **public key** (button **Copy public key**) and confirm the **fingerprint** with them,
for example by phone. Neither is secret. The private key never leaves the server: it is created the
first time the key is shown, kept sealed in the database, and therefore included in Omnia's backups
(restore a backup and the key comes back). A pack encrypted for another installation is refused
(`pack_wrong_installation`); one that cannot be decrypted is refused too (`pack_decrypt_failed`).

How TerraSource builds, encrypts and signs a pack: `docs/CUSTOM_PACKS.md`. How the offline bundles
are built: `docs/RELEASING.md`.

## Weekly cleanup

Every Sunday at 03:30 (local time; it catches up when the server was off) Omnia:

- deletes **closed** threats older than the retention (default 365 days, at least 90);
- deletes old rows of the logs that already have a retention (default 90 days, at least 30);
- removes update downloads and staged files that are no longer needed, and temporary files;
- runs `PRAGMA optimize`, and compacts the database (`VACUUM`) only when more than 20 % of it is free
  space and the disk has at least twice the database size free; otherwise compacting is skipped and
  the report says so.

It **never** deletes open threats, the audit log, or NIS2 incidents and their evidence. The page shows
the settings, the last report and the next run, and has a **Run now** button. Each run is listed in
the history.

## Switching things off

| What | How |
|---|---|
| Daily check for new versions | Switch off "Look for new versions once a day" on the page, or set `OMNIA_UPDATES=off` in `.env` |
| Automatic rule packages | Switch off "Update the malware rules automatically" |
| Weekly cleanup | Switch off "Run the weekly cleanup", or set `OMNIA_HOUSEKEEPING=off` |

Other variables: `OMNIA_SELF_UPDATE=on` allows self-install outside systemd (only when another service
manager restarts Omnia when it exits); `OMNIA_UPDATE_REPO=<owner>/<name>` reads releases from another
GitHub repository (forks; its releases must still be signed with the key built into the binary).

## Messages

| Code | Meaning |
|---|---|
| `network` | GitHub could not be reached (Internet connection, proxy, firewall) |
| `not_allowed_host` | A redirect pointed outside the allowed GitHub hosts; stopped |
| `not_found` | The release or one of its files is missing |
| `rate_limited` | GitHub asked to wait; try again in an hour |
| `bad_answer` | GitHub's answer could not be read |
| `too_large` | A file (downloaded or uploaded) is larger than allowed |
| `bad_signature` | The signature is not valid; nothing was installed |
| `bad_checksum` | The package does not match the signed description; it was deleted |
| `bad_manifest` | The release description is incomplete or wrong |
| `no_update` | There is no newer version |
| `not_ready` | Install was asked before the version was downloaded and checked |
| `busy` | Another check, download or cleanup is running |
| `disk_full` | Not enough free disk space |
| `manual_update_needed` | This installation must be updated by hand (see above) |
| `invalid_input` | The request to the update routes was not valid |
| `backup_failed` | The database copy before the install failed or did not pass `integrity_check`; nothing was changed |
| `install_failed` | Putting the new files in place failed; the previous files were put back and Omnia did not restart |
| `storage_error` | The update data could not be saved in the database |
| `not_newer` | The imported file is not newer than what is installed (version, rules or pack); refused |
| `wrong_platform` | The imported version is for another system |
| `bad_bundle` | The imported file is not a valid Omnia `.tar` (damaged, missing, extra or badly named entries) |
| `pack_entry_not_allowed` | A customisation pack holds something not allowed, or an entry that failed its check; the whole pack was refused |
| `pack_wrong_installation` | The pack was encrypted for another Omnia installation |
| `pack_decrypt_failed` | The pack could not be decrypted (damaged, or not encrypted with this installation's key) |

## Going back by hand

If something goes wrong outside the automatic rollback, stop Omnia, copy the files from
`data/updates/previous/<version>/` back to their places, copy
`data/backups/pre_update_<from>_to_<to>_<date>.db` over `data/omnia_database.db` (delete
`omnia_database.db-wal` and `-shm` next to it), delete `data/updates/state` and start Omnia again.
