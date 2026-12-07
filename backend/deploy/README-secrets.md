# Secrets at rest

Omnia stores a few secrets in its database: the SMTP password of the alert e-mails, the webhook
signing secret, the Telegram bot token and the two-factor (TOTP) secrets of the users. They are
saved encrypted (XChaCha20-Poly1305, `backend/src/secret_box.rs`); in the database they look like
`sb1:...`. The API never returns them: the settings pages show `********`.

## The key

The encryption key (32 random bytes) comes from, in this order:

1. the `OMNIA_SECRET_KEY` variable (base64 of 32 bytes), in the environment or in `.env`;
2. otherwise the file `data/keys/secret.key` (next to the database, `keys/secret.key` when
   `DB_PATH` points elsewhere). Omnia creates it on first start, readable only by the user that
   runs the service (Linux/macOS: folder `0700`, file `0600`; Windows: the file is sealed with
   DPAPI for the service account and its ACL allows only that account, SYSTEM and Administrators,
   see `README-platforms.md`).

To generate a key for `OMNIA_SECRET_KEY`: `openssl rand -base64 32`.

Older versions stored these secrets in clear: on the first start with this version they are
encrypted in place, nothing to do.

## Backups do not contain the key

The backups made from Omnia (`.db`, `.zip`, `.sql`, `.json`, `.csv`) hold the database only,
never `data/keys/`. This is on purpose: a stolen backup does not reveal the secrets.

**If the key is lost** (disk replaced, `data/keys/` deleted, a backup restored on a new machine
without the key), Omnia still starts, but the encrypted secrets cannot be read: re-enter the SMTP
password, the webhook secret and the Telegram token in Settings, and users with two-factor
authentication must enrol again (an Admin can reset it; `reset-admin` resets the Admin's).

## Moving Omnia to another server

Copy the key together with the database:

1. stop the service on the old server;
2. copy `data/omnia_database.db` **and** `data/keys/secret.key` (keep the permissions:
   `chmod 700 data/keys && chmod 600 data/keys/secret.key`), or copy the `OMNIA_SECRET_KEY` line of
   `.env`;
3. start the service on the new server.

Keep a copy of the key in a safe place separate from the backups (a password manager, a sealed
envelope): with the backups alone the secrets have to be re-entered.

Do not change the key on a running installation: values sealed with the old key become unreadable.
