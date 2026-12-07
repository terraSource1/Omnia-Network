# Self-defence (Autodifesa)

Omnia is open source: anyone can read how it works, attackers included. These defences protect
Omnia **itself** (its login, its files, its API) rather than the network it watches. Every defence
has a switch; all of them are **on** after installation, with the values below.

Where: **Settings → Autodifesa** (Self-defence), for Administrators and IT Managers. Other users do
not see the tab; every `/api/security/self-defense/` and `/api/security/audit` route is Admin-only on
the server, reads included. Every change on this page is written to the audit log
(`settings_changed:<section>`), with who made it and from which address.

A switch saves its card at once. Numbers are saved with the card's **Save** button. A card that says
"Not available in this version of Omnia" belongs to a defence this server does not have.

Code: `backend/src/login_defense.rs`, `integrity.rs`, `audit_chain.rs`, `password_policy.rs`,
`rate_limit.rs`, `self_defense_traps.rs`, `self_defense_store.rs` (the settings, one JSON value per
section in `system_settings`). UI: `frontend/js/views/settings_self_defense*.js`,
`frontend/css/self_defense.css`. Test of the page: `backend/tests/test_self_defense_ui.js`.

## Login defence

| Setting | Default | What it does |
| --- | --- | --- |
| Ban the address after too many failed logins | on | After **20** failed logins from one address within **60** minutes, the address is blocked for **1440** minutes (one day). |
| Trusted networks | none | Addresses that are never banned, one network per line (`192.168.10.0/24`). This computer (127.0.0.1) is never banned. |
| Alert when an administrator logs in from a new address | on | A notification and an email through the alert channels when an Administrator logs in from an address that is not among their last 20. |

The ban uses the firewall of the computer Omnia runs on (iptables). When Omnia may not change the
firewall, it keeps the ban itself and refuses the address's requests; the list of banned addresses
says which of the two holds each ban. A ban survives a restart of Omnia and is lifted when it
expires, or at once with **Unlock**.
Behind a trusted reverse proxy (`OMNIA_TRUSTED_PROXY`) the client address comes from the
`X-Forwarded-For` header, so Omnia never puts a ban into the firewall there and keeps it itself.

What it costs:

- **Colleagues behind the same router share one address** (NAT, a VPN concentrator, a proxy). One
  person typing a wrong password 20 times locks out everyone behind that address. Add the company's
  own networks to the trusted networks; the ban then only applies to addresses outside them.
- **Wrong passwords never lock an account** (decision of 2026-11-16): otherwise anyone could lock
  out the administrator by typing wrong passwords on purpose. Only the address that guesses is
  limited. An administrator locks an account by hand under **Banned addresses and locked accounts**
  (it stays locked until unlocked, and its open sessions end). A locked name gets the same refusal
  whether the account exists or not.
- The first login of a user from any address records it without an alert; after that only new
  addresses alert.

The old in-memory protection (5 failures in 10 minutes lock that address for 15 minutes, a threat
after 5 failures in 30 seconds) keeps working underneath and has no switch. Each password check
takes its attempt before the password is verified, so requests sent in parallel cannot pass the 5.

Sessions live only in the HttpOnly `omnia_session` cookie (never in the login answer, never sent as
`Authorization: Bearer`), marked `Secure` behind an HTTPS reverse proxy (`X-Forwarded-Proto: https`).
A session ends after the idle timeout (60 minutes when none was chosen) and always 12 hours after
the login.

## Integrity of Omnia's files

| Setting | Default | What it does |
| --- | --- | --- |
| Check the integrity of the files | on | Omnia compares the SHA-256 of its own program and of every file under `frontend/` with a saved fingerprint. |
| Check every (minutes) | 60 | How often the check runs; it also runs when Omnia starts. |

A difference raises a high-severity threat and an email listing the changed files (at most 50). The
card shows the status (no changes, files changed, not checked yet), the time of the last check, the
time of the saved fingerprint and the changed files.

**Accept current files** makes the files as they are now the new fingerprint. Use it after an update
you made by hand (for example a `git pull`). Signed updates imported through **Settings → Updates**
are accepted on their own. If you do not know who changed the files, do not accept them: look for the
cause first.

What it costs: each check reads every file once (a few seconds of disk work on a small machine,
nothing kept in memory).

## Strong passwords

| Setting | Default | What it does |
| --- | --- | --- |
| Require strong passwords | on | Every new password must meet the rules below. |
| Minimum length | 12 | 8 to 64 characters. |
| Kinds of character required | 3 | Out of four: lower case, upper case, digits, symbols (1 to 4). |
| Refuse common passwords | on | About 1 000 well-known passwords are refused, whatever their case. |
| Refuse passwords that contain the user name | on | For user names of 3 characters or more, whatever their case. |

A password is never longer than 128 characters. The rules apply wherever a password is set: the
first setup, a new user, an administrator changing a user's password, a user changing their own,
and the `reset-admin` recovery command. Existing passwords keep working until they are changed.
When the switch is off only the basic checks remain.

The password fields show each rule as met or not met while typing. A refused password lists the
reasons (too short, too few kinds of character, a common password, contains the user name, too
long).

### Changing your own password

Every logged-in user changes their own password from the user menu (**Change password**): current
password, new password with the rule meter, confirmation. `POST /api/auth/me/password`
`{"current_password", "new_password"}` (session required, any role) checks the current password,
then the rules above. On success the user's other sessions are closed and the current one stays.
A wrong current password counts as a failed login for the address (`current_password_wrong`; after
the limit `too_many_attempts`, 429) and is written to the audit log (`password_change_failed`); a
change is written as `password_changed`. The fields are never `type="password"`.

### The last administrator

The server refuses to delete your own account (409 `cannot_delete_self`) and to delete or demote
the last active administrator (409 `last_admin`). An active administrator is an Administrator or IT
Manager with a password set. The check and the change are a single SQL statement, so two requests
at once cannot remove the last two administrators. The user form shows the reason.

## Request limit

| Setting | Default | What it does |
| --- | --- | --- |
| Limit the requests per address | on | One address may make **600** requests a minute to Omnia's API (60 to 100 000). |

Above the limit Omnia answers "too many requests" (HTTP 429) and says when to try again. This
computer (loopback) has no limit; a live connection (WebSocket) counts once.

What it costs: a value too low slows down people with many Omnia tabs open, or many users behind one
shared proxy (they share one address). The default leaves plenty of room for normal work.

## Traps

| Setting | Default | What it does |
| --- | --- | --- |
| Filter of dangerous requests (WAF) | on | Refuses requests carrying known attack patterns (SQL injection, path traversal, command injection, scripts) and records a threat. Addresses on the safe-list are never filtered. |
| Block whoever opens a decoy page | on | Pages such as `/.env`, `/.git/config` or `/wp-login.php`, which no user ever opens. A visitor is blocked in the firewall at once. |
| Decoy ports | on | TCP ports opened on purpose (1080, 1433, 1521, 2049, 2121, 3389, 5432, 5900, 8081, 8443, 8888, 9000, 9200, 11211) so that a port scan is noticed at once. |

What switching them off costs:

- **WAF off**: requests with attack patterns reach Omnia's routes, which still check their own
  input. Switch it off only when it blocks a legitimate use by mistake, and switch it back on.
- **Decoy page block off**: the visit is still recorded as a threat, but the address is not blocked.
  Useful while a security scanner you run yourself tests Omnia (better: put the scanner on the
  safe-list).
- **Decoy ports off**: the ports are closed at once and opened again when you switch them back on.
  Useful when another program on the same computer needs one of those ports. Scans are then noticed
  only through the firewall log.

## Banned addresses and locked accounts

The list of addresses banned by the login defence (address, reason, since, until, held by the
firewall or by Omnia only) and of locked accounts (user name, locked until, or until unlocked for a
lock made by hand). **Lock** locks an account by name; **Unlock** lifts one at once. Both are
written to the audit log.

## Security audit log

Logins (successful and failed), bans and unlocks, locked and unlocked accounts, logins from a new
address, users created, changed and deleted, password changes, backups created and restored, file
integrity changes and accepts, and every change of a setting. Each entry carries when, who, from
which address and the details.

The log is a **hash chain**: each entry contains the fingerprint of the one before it, so an entry
edited or deleted in the database breaks the chain. **Verify chain** checks every entry and says
"Chain intact" with the number of entries checked, or the number of the first broken entry. Omnia
keeps the last 200 000 entries; the oldest are removed with a marker that keeps the check working.

The old text file `logs/security_audit.log` is still written, for tools that read it.

## API

Admin only. Refusals are `{"detail": code, "code": code, "error": code}`; every PUT answers the saved
section and a value out of range is refused with `invalid_request`.

| Route | Body / answer |
| --- | --- |
| `GET/PUT /api/security/self-defense/login` | `ban_enabled`, `ban_after_failures`, `ban_window_minutes`, `ban_minutes`, `trusted_networks`, `new_ip_alert_enabled` (the retired `account_lock_*` keys are accepted and ignored) |
| `GET /api/security/self-defense/bans` | `{"bans": [{"ip", "reason", "since", "until", "firewall"}]}` |
| `DELETE /api/security/self-defense/bans/:ip` | `{"status": "removed"}` |
| `GET /api/security/self-defense/locked-accounts` | `{"accounts": [{"username", "until"}]}` (`until` null: locked by hand) |
| `POST /api/security/self-defense/locked-accounts/:username` | `{"status": "locked"}`; 409 `already_locked`, 400 for one's own name |
| `DELETE /api/security/self-defense/locked-accounts/:username` | `{"status": "removed"}` |
| `GET/PUT /api/security/self-defense/integrity` | `enabled`, `interval_minutes` (PUT); the GET adds `status`, `checked_at`, `baseline_at`, `changed` |
| `POST /api/security/self-defense/integrity/accept` | `{"status": "accepted"}` |
| `GET/PUT /api/security/self-defense/passwords` | `enabled`, `min_length`, `min_classes`, `block_common`, `block_username` |
| `GET /api/security/password-policy` | the same object, without a session (the setup page uses it) |
| `GET/PUT /api/security/self-defense/rate-limit` | `enabled`, `per_minute` |
| `GET/PUT /api/security/self-defense/traps` | `waf_enabled`, `canary_block_enabled`, `decoy_ports_enabled` |
| `GET /api/security/audit?page=&per_page=&event=` | `{"items": [{"id", "at", "actor", "ip", "event", "details"}], "total"}` |
| `GET /api/security/audit/verify` | `{"ok", "checked", "broken_at"}` |

Refusal codes shown to users: `invalid_request`, `weak_password` (with `reasons`: `too_short`,
`few_classes`, `common`, `contains_username`, `too_long`), `rate_limited`, `account_locked`,
`storage_failed`.
