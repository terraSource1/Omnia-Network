# Customisation packs

What one customer asks for beyond the shared program reaches that customer's Omnia as a
**customisation pack**: a file of **data** signed by TerraSource. New functions never go into a
pack: they go into the main code and the normal update, for everyone (AGPL; there is never a
separate program version per customer).

The code is in `backend/src/packs/`; the Admin imports a pack on the Updates page
(`POST /api/updates/packs/import`, see `docs/UPDATES.md`).

## What a pack can hold

Only these entries. Each one passes the same checks as Omnia's own data, and **anything else
refuses the whole pack** (`pack_entry_not_allowed`); an allowed entry that fails its check refuses
it too (`pack_entry_invalid`, with the entry's path).

| Entry | What it is | Checks |
|---|---|---|
| `branding/logo.png` or `branding/logo.webp` | the company logo (one of the two) | at most 1 MiB, a real PNG / WebP picture (header and full decode), at most 4096 px per side; re-encoded like an uploaded logo. **No SVG**: an SVG can carry script |
| `branding/theme.json` | colours of the page | a JSON object of `accent`, `background`, `text_primary`, `text_secondary` only, each `#rrggbb`, at most 4 KiB |
| `sector_templates/<sector>.json` | a tailored template of `hospital`, `logistics`, `manufacturing` or `corporate` | the shipped template's format and every rule the shipped templates follow (`sector_templates::validate`), only that sector's own area keys, at most 20 areas, 200 departments, 100 rooms per department, 300 catalogue entries, 512 KiB |
| `snmp_templates/<name>.json` | recognition and metrics of a particular SNMP device | the SNMP template loader (`snmp::templates::parse_template`): known kinds and categories, OIDs only, never a write; at most 64 KiB; the id must not be one of the shipped templates (a pack adds, never replaces) |
| `recognition/<name>.json` | device recognition rules | the shape of Omnia IoT's built-in category rules (`iot::pack_rules`): evidence keys the built-in rules read, a pattern (size-limited regular expression, at most 256 characters), a known category, an optional vendor name, weight 1–40, at most 100 rules per file |
| `settings.json` | prepared settings | a JSON object of allowed keys only, each with its type and range: `company_name` (text, 1–100 characters), `digest_language` (`it`/`de`/`en`/`fr`/`es`), `morning_summary_hour`, `weekly_report_hour`, `nightly_scan_hour`, `network_check_hour` (0–23), `weekly_report_day` (1–7) |

Names (`<name>`) are lowercase letters, digits, `_` and `-`. A pack holds at most 64 entries and
10 MiB.

**A pack never holds:** programs, scripts, libraries, HTML, JavaScript, CSS, SVG, YARA rules,
users, passwords, tokens, keys, licences, or any security switch (2FA, access rules, firewall,
updates). Those either belong in the shared program or must stay under the Admin's control.

### Why data and never code

A signed pack runs with the trust of the release key. If a pack could carry code, a mistake in one
customer's pack, or a stolen copy of it, could run anything on that server. Data passes the same
checks as the data Omnia ships, so the worst a bad pack can do is show a wrong colour or a wrong
label, and every change it makes can be removed.

## Where it lives on the installation

- `data/packs/<pack_id>/<version>/`: the pack's entries; `installed.json`: what it is and what it
  brought; `before/`: the branding files it replaced.
- `data/branding/`: the logo and the theme in use (also the logo uploaded by hand). Nothing of the
  user lives under the folders an update replaces (`manifest::PAYLOAD_PATHS`), so **no update
  removes a pack or a logo**. A logo that older versions kept in `frontend/assets/` is moved to
  `data/branding/` once, at startup.
- The SNMP templates, recognition rules and sector templates of the installed packs are used next
  to the shipped ones (checked again at every start).

**Install** (Admin, one at a time): signature, then (encrypted pack) recipient and decryption,
then format, every entry, and the version: a pack is never replaced by the same or an older
`version` of the same `pack_id` (`not_newer`). The new version is unpacked beside the previous one,
which stays until the new one is applied: any failure puts everything back (`install_failed`).

**Remove** (`DELETE /api/updates/packs/<pack_id>`): the pack goes with what it brought (logo,
theme, settings back to what they were before), except what someone changed since.

## The file

`<name>.omnia-pack`, the **one file the Admin imports**: an uncompressed tar of exactly two
entries, `pack` and `pack.sig`.

- `pack` is the `OMNIAPK1` pack (plain), or the encrypted envelope around it (below):

  ```text
  "OMNIAPK1"         magic
  u32 big endian     header length
  header             compact JSON {"pack_id","version","created_at","label","contents":[paths]}
  entries            in the order of contents: u16 BE path length, path, u32 BE data length, data
  ```

  `pack_id`: 2–48 characters `[a-z0-9_-]`, starting with a letter or digit. `version`: `x.y.z`.
  `label`: shown to the Admin (untrusted text, escaped by the page). `contents`: every entry, sorted.
- `pack.sig` is the base64 Ed25519 signature by the **release key** (`docs/RELEASING.md`) of
  `"omnia-pack-v1\n"` followed by the `pack` bytes. This domain prefix means a pack signature can
  never pass as a manifest or rules bundle signature, and those never pass as a pack signature.

The signature is checked over the `pack` bytes before anything of the pack is read or decrypted.

## Encrypted for one installation

Optional, per pack. A pack made for one customer can be encrypted so that only that customer's
Omnia can open it. The signature still proves it comes from TerraSource; the encryption hides the
content on the way and makes the file useless on any other installation. Packs for many customers
stay plain.

- **Installation key:** each installation has an X25519 key pair, created the first time the Admin
  opens it on the Updates page (`GET /api/updates/packs/installation-key`). The private half is
  sealed with the installation's secret key in the database, so Omnia's own backups carry it (the
  backup must be restored with the same `data/keys/secret.key`); it is never shown, logged or sent.
  The Admin sends TerraSource the **public key** and its **fingerprint** (16 hex characters), for
  example by e-mail; neither is secret.
- **Envelope:**

  ```text
  "OMNIAPKE"         magic
  u8                 format version (1)
  16 bytes           recipient fingerprint: SHA-256(public key)[..16]
  32 bytes           ephemeral X25519 public key (new for every pack)
  12 bytes           nonce
  ciphertext + tag   ChaCha20-Poly1305 of the plain pack; the 69 bytes above are the associated data
  ```

  Key: HKDF-SHA256 (salt = ephemeral public key ‖ recipient public key, input = the X25519 shared
  secret, info = `omnia-pack-encryption-v1`), 32 bytes.
- **Order of checks:** the signature (over the whole envelope), then the recipient fingerprint
  (`pack_wrong_installation`), then the decryption (`pack_decrypt_failed`), then every step of a
  plain pack.

## How TerraSource builds, encrypts and signs a pack

On the maintainer's PC, with a build of this repository (`backend/target/release/omnia_backend_rust`):

1. Put the entries in a folder, with the layout above:

   ```text
   acme/
     branding/logo.png
     branding/theme.json
     settings.json
     snmp_templates/acme-ups.json
   ```

2. Build (every entry is checked as on import; a file a pack may not hold stops the build):

   ```bash
   omnia_backend_rust pack build acme --id acme --version 1.0.0 --label "ACME Spa" --out acme-1.0.0.pack
   ```

   For one installation only, add the public key the customer sent:
   `--encrypt-to <base64 public key>` (the tool prints the fingerprint: compare it with the one the
   customer sent).

3. Sign with the release key in the pack domain:

   ```bash
   omnia_backend_rust sign --pack acme-1.0.0.pack            # key: OMNIA_RELEASE_KEY or ~/.config/omnia-release/
   omnia_backend_rust sign --pack acme-1.0.0.pack --key /media/usb/omnia-release-ed25519.pem
   ```

   The key file must be owner-only (`chmod 600`) and match `RELEASE_PUBLIC_KEY_B64` or
   `RELEASE_RESERVE_PUBLIC_KEY_B64` of the program. A password-protected key asks its password at the
   terminal (through `openssl`, which must be installed); it is never given on the command line.
   It writes `acme-1.0.0.pack.sig` and **`acme-1.0.0.omnia-pack`**, the file to send.

4. The customer's Admin imports `acme-1.0.0.omnia-pack` on the Updates page. A later change is the
   same `--id` with a higher `--version`.

## Refusals

`{"detail": code, "code": code, "error": code}` (plus `"entry"` for an entry refusal):
`too_large`, `disk_full`, `busy`, `bad_bundle`, `bad_signature`, `pack_wrong_installation`,
`pack_decrypt_failed`, `bad_pack`, `pack_entry_not_allowed`, `pack_entry_invalid`, `not_newer`,
`not_found`, `install_failed`, `storage_error`, `invalid_input`.
