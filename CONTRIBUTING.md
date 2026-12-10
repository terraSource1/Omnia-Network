# Contributing to Omnia

Thank you for helping. Omnia is a community open source project under the
**GNU Affero General Public License, version 3 only** (`AGPL-3.0-only`, see `LICENSE`). Nothing is
sold, there are no licence tiers, and every installation has every feature.

- Security problems: **never** in a public issue. Follow `SECURITY.md`.
- The names "Omnia" and "TerraSource" and the logos: see `TRADEMARKS.md`.

## How to contribute

1. **Talk first for anything big.** Open an issue that describes the problem or the idea before
   writing a large change, so the work fits the project's direction (`README.md`, `CLAUDE.md`).
2. **Fork and branch.** One topic per branch and per pull request.
3. **Write the change and its tests** (see "Tests to run" below).
4. **Open a pull request** against the default branch. Say what changes for the user, how you tested
   it, and where third-party code or data comes from, if any.
5. **Sign the CLA** when the CLA Assistant bot asks (once, see below).
6. A maintainer reviews the pull request. Changes may be asked for; nothing is merged without review.

Commit messages are in English, in the form `type: description` (`feat`, `fix`, `refactor`, `docs`,
`test`, `chore`, `perf`, `ci`).

## Contributor License Agreement (CLA)

Before your first pull request can be merged, you sign the **Omnia Contributor License Agreement**
(`docs/legal/CLA.md`).

**Why.** The CLA is a **licence, not an assignment**: you keep the copyright in your work. You give
Salvatore Lombardo (TerraSource), who maintains Omnia, a broad, irrevocable licence to use and
distribute your contribution, including a patent licence and the right to license it under other
terms as well. This keeps the whole project under one clear set of rights, so it can be defended,
moved to a newer licence, or offered to organisations that cannot use the AGPL, without tracking down
every contributor years later. Your contribution is always also released under the licence Omnia has
when you submit it (`AGPL-3.0-only`), and nobody loses the right to use that version.

**How.** When you open your first pull request, the **CLA Assistant** bot (cla-assistant.io) adds a
comment with a link. Log in with your GitHub account, fill in the form (full name, e-mail, whether you
sign for yourself or for your employer and, for an employer, its name) and accept. The check on the
pull request turns green; you do not sign again for later pull requests unless the CLA text changes.

- **Signing for your employer:** if your employer may own what you write (most employment contracts
  say so for work done on the job), sign "on behalf of my employer" only if you are allowed to bind
  your employer, or ask your employer for permission first.
- **What is stored:** CLA Assistant keeps your GitHub user name, the name and e-mail you enter, the
  choice self/employer and the date. See section 8 of the CLA and `docs/PRIVACY_BY_DESIGN.md`.
- **Bots** such as `dependabot[bot]` cannot sign: they are on the CLA Assistant allow-list, and their
  dependency updates are reviewed like any other change.

## Code rules (short version of `CLAUDE.md`)

- **English** for source code, identifiers, comments, logs, commit messages and repository documents.
- **Every user-facing text in five languages:** Italian, German, English, French and Spanish, in
  `frontend/js/locales/*.js`. New keys go next to the related keys of the same area, never at the end
  of the file. Then regenerate the JSON: `node backend/tools/i18n_locales_to_json.js`.
- **No browser may save an Omnia password:** never `type="password"`. Secret fields are
  `type="text" class="omnia-secret" autocomplete="off" spellcheck="false"`, masked by CSS.
- **Escape every value** that comes from the server, a scan or a user before it goes into HTML
  (`escapeHTML`): scanned devices control titles, banners and certificates.
- No inline event handlers (`onclick=`) and no inline styles: use `data-on-click` and CSS classes.
- Priority: security, then data integrity, then performance, then looks.
- **RAM budget:** Omnia must run on machines with 2 GB of RAM. No caches that grow without a limit,
  heavy parts loaded only when needed, and no AI models.
- Background jobs stay off in the test environment (`threats::is_test_env()`).
- Third-party code, data or images: only under a licence compatible with `AGPL-3.0-only`, with its
  origin and licence added to `THIRD_PARTY_NOTICES.md`. Vendor names describe devices only: no vendor
  logos and nothing that suggests a partnership (see `TRADEMARKS.md`).
- `data/`, `logs/`, `.env` and any key or password never go into Git.

## Tests to run

Run the tests of the area you changed, and always the frontend checks before you push:

```bash
# Rust (in backend/): the library tests of your module and your integration test file
cargo check --lib
cargo test --lib -- <module filter>
cargo test --test it <test file>::   # most test files are modules of tests/it/main.rs
cargo test --test <test file>        # the ones left in tests/ (they change process-wide state)

# frontend checks (from the repository root)
node backend/tests/test_no_password_inputs.js
node backend/tests/test_i18n_key_parity.js
node backend/tests/test_i18n_placeholders.js
node backend/tests/test_i18n_unused_keys.js
node backend/tools/i18n_locales_to_json.js --check
node backend/tests/test_inline_styles.js
node backend/tests/test_no_inline_handlers.js --strict
node backend/tests/test_html_escaping.js
node backend/tests/test_frontend_api_paths.js
node backend/tests/test_frontend_handlers_resolve.js
node backend/tests/test_js_globals_budget.js
npm --prefix backend/tools run check:limits

# Python tests (they start the Rust binary)
python -m pytest backend/tests -q -p no:cacheprovider
```

A new route below the Administrator level also needs its entry in `backend/src/scope_rules.rs` and
in `backend/tests/route_levels.txt` (see the tests `route_levels` and `area_access`).

## Licence of your contribution

By submitting a pull request you confirm that you have the right to contribute the work, and that it
is licensed as described in the CLA: under `AGPL-3.0-only` to everyone, and under the CLA's licence to
Salvatore Lombardo (TerraSource).
