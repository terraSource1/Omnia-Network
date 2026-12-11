# Releasing Omnia

How a maintainer builds, signs and publishes an Omnia release and a monthly YARA rules bundle.
Everything runs on the maintainer's PC (Linux x86_64); there is no CI release job. The tools are in
`backend/tools/release/`; how installations check, verify, install and roll back is in `docs/UPDATES.md`.

## The release key

Every release is signed with an Ed25519 key. Installations trust only the public halves compiled into
the program, in `backend/src/updates/signing.rs`: the **release key** (`RELEASE_PUBLIC_KEY_B64`) and the
**reserve key** (`RELEASE_RESERVE_PUBLIC_KEY_B64`, empty until it is generated). A manifest, rules
bundle or pack signed by either key is accepted; anything else is refused, whoever uploads it.

- **Location:** `~/.config/omnia-release/omnia-release-ed25519.pem`, mode `600` (owner only). The tools
  refuse a key file that group or others can read. Another path can be given with `OMNIA_RELEASE_KEY`.
- **Password:** the key should be password-protected (PKCS#8 `ENCRYPTED PRIVATE KEY`), so a stolen
  copy alone is useless. `make_release.sh`, `make_rules_release.sh` and `omnia_backend_rust sign --pack`
  ask the password once at the terminal, without echo; it is never a command-line argument and never
  written to a file (the scripts hand it to openssl through a pipe). An unprotected key still works,
  with a warning, until it is protected. For scripted runs only, `OMNIA_RELEASE_PASS_STDIN=1` reads the
  password from the first line of standard input.
- **Lost key:** releases can still be signed with the reserve key (below), so installations keep
  receiving updates. Without a reserve key, a new key needs a new program version that every user
  installs by hand.
- **Changing the key on purpose:** put the new public key in `signing.rs` and publish that version signed
  with the **old** key; the version after it is signed with the new key.
- **Leaked key:** treat it as a security incident (`docs/SECURITY_RESPONSE.md`, section 7).

### Protecting the existing key with a password (once)

Run these yourself, in a terminal; openssl asks the new password twice, without echo:

```bash
cd ~/.config/omnia-release
openssl pkcs8 -topk8 -v2 aes-256-cbc -scrypt -in omnia-release-ed25519.pem -out omnia-release-ed25519.protected.pem
chmod 600 omnia-release-ed25519.protected.pem
# the protected copy must give the same public key (the value of RELEASE_PUBLIC_KEY_B64):
openssl pkey -in omnia-release-ed25519.protected.pem -pubout -outform DER | tail -c 32 | openssl base64 -A; echo
# only when it matches: replace the unprotected file
shred -u omnia-release-ed25519.pem && mv omnia-release-ed25519.protected.pem omnia-release-ed25519.pem
```

Replace the unprotected copies on the USB sticks too (below). Keep the password in a password manager
or on paper in a different place from the sticks: the key without the password cannot sign, and the
password without the key is useless.

### The reserve key

A second key pair, generated once, kept offline and never used while the release key is fine. Its
public half goes into the program **before the first public release**, so that every installation
already trusts it on the day the release key is lost or leaked.

```bash
backend/tools/release_keys.sh ~/.config/omnia-release            # asks the new password twice
```

The script writes `omnia-release-reserve-ed25519.pem` (encrypted with the password, mode `600`),
`.pub.pem` and `.pub.b64`, refuses to overwrite anything and refuses a folder inside a git working tree.
It prints the public key: paste it into `RELEASE_RESERVE_PUBLIC_KEY_B64` in
`backend/src/updates/signing.rs`, commit that change and ship it in the next release. Use a different
password from the release key's. `--name` picks another file name (for example for a replacement of
the release key).

To sign with the reserve key, point the tools at it: `OMNIA_RELEASE_KEY=~/.config/omnia-release/omnia-release-reserve-ed25519.pem`.
The tools say "signing with the RESERVE release key". After switching, generate a new reserve key and
ship its public half as described in `docs/SECURITY_RESPONSE.md`, section 7.

### USB copy of `~/.config/omnia-release/`

The maintainer does this by hand; no tool and no agent ever reads this folder.

1. Use a USB stick that holds nothing else, ideally two sticks kept in two different places (for example
   one at home in a drawer that locks, one at a trusted person's or in a bank safe-deposit box).
2. Copy the whole folder, keeping the owner-only permissions:
   `cp -r --preserve=mode ~/.config/omnia-release /media/<stick>/`.
3. Check the copy: for each `.pem`, `openssl pkey -in /media/<stick>/omnia-release/<file>.pem -pubout -outform DER | tail -c 32 | openssl base64 -A`
   must print the value in `signing.rs` (openssl asks the password of a protected key).
4. Unmount the stick (`umount`), unplug it and store it. Never leave it plugged into the PC.
5. Repeat after each change to the folder (new reserve key, key protected with a password), and check
   once a year that the sticks still read.

### First setup

Only for a first setup or a replacement key (never overwrite an existing key):

```bash
backend/tools/release_keys.sh ~/.config/omnia-release --name omnia-release-ed25519
```

The printed public key goes into `RELEASE_PUBLIC_KEY_B64` (first setup) or is shipped as described above
(replacement).

## Versions and channels

- Versions follow semantic versioning: `MAJOR.MINOR.PATCH`, with `-beta.N` / `-rc.N` for pre-releases
  (`1.3.0-beta.1`). Omnia stays on `0.x` until the first public release. The tag is the version with a
  leading `v` (`v1.2.0`); the version in `backend/Cargo.toml` must be the same (without the `v`).
- **stable**: full releases. **beta**: pre-releases, published with GitHub's "pre-release" flag; only
  installations set to the beta channel see them. A version with a `-` suffix is beta by default and
  cannot go to stable.
- Rules bundles have their own tags, `rules-YYYY.MM` (a second bundle in the same month:
  `rules-YYYY.MM.N`), independent of the app version.

## Security releases

For a release that fixes a vulnerability:

1. Build it with `--security`: the manifest says `"security": true`, installations show the release at
   the top with a highlighted badge and raise one notification to the Admins. Nothing is installed
   without an Admin.
2. Publish a GitHub security advisory for the repository (affected versions, fixed version, CVE if any).
3. Mention the advisory in the release notes in all five languages.

The full process (reporting, timelines, supported versions) is in `docs/SECURITY_RESPONSE.md`.

## Step by step: app release

1. Start from a clean, up-to-date `master` with the tests green (`cargo test`, pytest, node checks),
   `cargo deny check` passing in `backend/` and `agent/omnia-agent/`, and the crate list of
   `THIRD_PARTY_NOTICES.md` current (`node backend/tests/test_third_party_notices.js`; see
   "Licences and SBOM" below).
2. Set the version in `backend/Cargo.toml` and update the lock file:
   ```bash
   sed -i 's/^version = "0.1.0"/version = "0.2.0"/' backend/Cargo.toml
   (cd backend && cargo update --workspace --offline)
   ```
   (`make_release.sh` prints this exact line when the versions differ.)
3. Draft the release notes from the conventional commits since the last `v*` tag:
   ```bash
   python3 backend/tools/release/draft_notes.py 0.2.0          # --since <ref> when there is no tag yet
   ```
   Edit `backend/tools/release/release-notes/0.2.0.json`: review the English text, translate it into
   Italian, German, French and Spanish, remove every `TODO-translate`. Plain text only.
4. Commit: `git commit -am "chore: release 0.2.0"` (the tree must be clean).
5. Build and sign:
   ```bash
   backend/tools/release/make_release.sh 0.2.0                  # --channel beta, --security when needed
   ```
   It refuses a dirty tree, an invalid version, an existing tag or output folder, a Cargo.toml
   version mismatch, incomplete or untranslated notes, and a key that is missing, readable by others,
   opened with a wrong password, or neither the release key nor the reserve key of `signing.rs`
   (a protected key's password is asked here, once). It stops when `cargo deny check` (advisories,
   bans, licences, sources) fails in `backend/` or `agent/omnia-agent/`: update the crate, or explain in
   that folder's `deny.toml` why the advisory does not apply. Then `build_release_binaries.sh` copies the
   commit to a temporary folder and runs `cargo build --release --locked` there (Linux x86_64) and,
   when `x86_64-w64-mingw32-gcc` and the Rust target `x86_64-pc-windows-gnu` are installed, the Windows
   server and endpoint agent; other platforms are reported as skipped. The build paths are remapped
   (`--remap-path-prefix`), and a binary that still contains the builder's home folder path is
   refused, so no path of the build machine ships. Each package is a zip of exactly the
   `PAYLOAD_PATHS` of `backend/src/updates/manifest.rs` (the binary at the root, the other paths taken
   from the committed tree of `HEAD`), with sorted entries and the commit time as timestamp, so the
   same commit gives the same zip. It writes the manifest, signs it with
   `openssl pkeyutl -sign -rawin`, verifies the signature with the public keys of `signing.rs` and
   writes everything to `dist/0.2.0/`:
   `omnia-manifest.json`, `omnia-manifest.json.sig`, `omnia-0.2.0-<platform>.zip`, one offline bundle
   `omnia-update-0.2.0-<platform>.tar` per package (see "Offline bundles" below), the Windows install
   kit `omnia-0.2.0-windows-x86_64-install.zip` (the Windows package laid out as
   `C:\ProgramData\Omnia`, with `bin\omnia_backend_rust.exe`, the service scripts, the licences and
   `agent_dist\windows-x86_64\omnia-agent.exe`; not an update package, so not in the manifest), `SHA256SUMS`,
   `BUILD_INFO` (commit, channel, platforms; not uploaded). `dist/` is never committed.
6. Publish:
   ```bash
   backend/tools/release/publish_release.sh 0.2.0               # prints the gh command, publishes nothing
   backend/tools/release/publish_release.sh 0.2.0 --yes         # verifies again, then runs it
   ```
   The script verifies every signature and checksum again and checks that each offline bundle holds
   exactly the verified files, then creates the GitHub release `v0.2.0` on the built commit
   (`--target`), with the English notes, the pre-release flag for beta, and the assets (offline bundles
   and the Windows install kit included).
   The tag is created by GitHub on that commit; run `git fetch --tags` afterwards.
   The public repository holds clean snapshots (`git archive` of the release commit), not this
   repository's history: set `OMNIA_RELEASE_PUBLIC_COMMIT=<public commit id>` and the script tags that
   commit instead, after checking that its files are exactly those of the built commit (export-ignore
   files left out).
7. Push the release commit to `master` if it is not there yet.

`OMNIA_RELEASE_SKIP_BUILD=1` packs the binaries already in the target folder instead of building. Run
`backend/tools/release/build_release_binaries.sh` first (no key needed, it takes the long part); it
writes `omnia-release-build.txt` with the commit and platforms into the target folder, and
`make_release.sh` refuses binaries built from another commit. `CARGO_TARGET_DIR` is respected.

## Licences and SBOM

Part of every app release: points 1 and 2 before step 4 (commit), point 3 after step 5 (build and
sign), point 4 after step 6 (publish).

1. Licence policy: `cargo deny check` in `backend/` and in `agent/omnia-agent/` (rules in each
   folder's `deny.toml`: only licences compatible with AGPL-3.0-only, crates.io only, RustSec
   advisories). An advisory that does not affect Omnia goes in `[advisories] ignore` with its
   reason; drop the entry once the fixed version is in `Cargo.lock`.
2. Third-party list: after any lock file change run `python3 backend/tools/third_party_notices.py`
   and commit `THIRD_PARTY_NOTICES.md` (the node check above fails until you do). A new vendored
   file, font, rule set, data source or image is added to that file by hand.
3. SBOM: write the CycloneDX 1.5 files into the release folder:
   ```bash
   backend/tools/make_sbom.sh dist/0.2.0/sbom
   ```
   It writes one SBOM per binary and platform (`omnia-backend-<target>.cdx.json`,
   `omnia-agent-<target>.cdx.json`, platforms in `SBOM_TARGETS`), one for the vendored JavaScript
   (`omnia-frontend-vendor.cdx.json`, refused when a vendored file changed without updating the
   script) and, with cargo-about installed, `THIRD_PARTY_LICENSES-backend.html` and
   `THIRD_PARTY_LICENSES-agent.html` (licence texts of the shipped crates). Local paths of the
   build machine are replaced by `/omnia`. Tools: `cargo install cargo-cyclonedx --locked` and
   `cargo install cargo-about --locked --features cli`.
4. After step 6, attach them to the GitHub release (`publish_release.sh` does not upload the
   `sbom/` folder): `gh release upload v0.2.0 dist/0.2.0/sbom/*`. Keep them with the release: the
   Cyber Resilience Act asks the manufacturer to draw up an SBOM for each release.

## Offline bundles

Servers and PCs without Internet are updated by hand: the Admin downloads the offline bundle of their
platform on a connected computer, carries it on a USB stick and imports it on the Updates page
(`POST /api/updates/import`, step by step in `docs/UPDATES.md`).

- **What it is:** `omnia-update-<version>-<platform>.tar`, an uncompressed tar (ustar) holding exactly
  three files, in this order: `omnia-manifest.json`, `omnia-manifest.json.sig` and
  `omnia-<version>-<platform>.zip`. Nothing is added or re-signed: the bundle carries the signed
  manifest of the release, so an import passes the same checks as the online update (signature with
  the key built into the program, newer version, platform, size and SHA-256, the same unpacking),
  then the usual Install step with backup and automatic rollback. A bundle with any other entry, a
  folder, a link or a `../` name is refused whole.
- **Built by:** `make_release.sh`, after the signature is verified (one bundle per package, listed in
  `SHA256SUMS`). The tool is `backend/tools/release/offline_bundle.py` (`build <folder>`,
  `check <folder>`); the metadata is fixed (mode 644, owner 0, the manifest's `published_at` as time),
  so the same release files always give the same bundle.
- **For a release folder made before bundles existed:**
  ```bash
  backend/tools/release/make_offline_bundles.sh 0.2.0
  ```
  It verifies the manifest signature with the key of `signing.rs` and every package against the
  manifest, writes the missing bundles (never overwrites one) and rewrites `SHA256SUMS`; publish
  the folder as usual afterwards.
- **Published:** next to the other assets by `publish_release.sh`, which refuses a missing bundle or
  one whose files differ from the verified release.
- A bundle is as large as its package (up to 300 MiB); the import accepts at most the largest package
  plus 1 MiB.

## Step by step: monthly rules bundle

1. Update the rules under `backend/rules/yara/` (licences checked, `ATTRIBUTION.md` updated) and commit.
2. Pack and sign:
   ```bash
   backend/tools/release/make_rules_release.sh 2026.12
   ```
   It runs the packer `backend/tools/release/pack_rules.py`, which writes one `OMNIARB1` bundle (format
   in `backend/src/updates/rules_bundle.rs`), reads the version and the rule sources from the bundle
   header, writes `omnia-rules-manifest.json`, signs the manifest and the bundle and verifies both
   signatures, into `dist/rules-2026.12/`.
3. Publish with `backend/tools/release/publish_release.sh rules-2026.12` (then `--yes`). A rules release
   never takes GitHub's "Latest" badge from the app release.

Installations with "update rules automatically" switched on install a newer verified bundle by
themselves after a test compile; the others show it on the Updates page.

## Agent binaries (release signature)

The endpoint agent (`agent/omnia-agent`) trusts the same release key and reserve key as the server:
`agent/omnia-agent/build.rs` reads `RELEASE_PUBLIC_KEY_B64` and `RELEASE_RESERVE_PUBLIC_KEY_B64` from
`backend/src/updates/signing.rs` when the agent is built, so there is no second copy to keep in step
(an agent built after the reserve key is pasted trusts it too). Omnia servers sign agent configurations
and rule bundles with their own key in `data/keys`; an agent binary offered as an update must also
carry a signature by the release key (threat T-014), made on the maintainer's PC like every other
release signature.

What is signed: the domain `omnia-agent-binary-v2` and a newline, the version and a newline, the
platform id (`linux-x86_64` or `windows-x86_64`) and a newline, followed by the exact bytes of the
binary (`AGENT_BINARY_SIGNATURE_DOMAIN` and `agent_binary_signed_message` in `signing.rs`). The domain
keeps the signature from being used as a manifest, rules bundle or pack signature; the version and
platform keep a genuine binary from being offered as another version (an older one, say) or for
another platform: Omnia and the agent check them against the signed manifest. The result is one
base64 line.

1. Build the agent binaries from the release commit (`backend/deploy/agent_dist.sh --build` builds both
   into `agent/omnia-agent/target/`, or build them as you usually do).
2. Sign each one with the release key, the same tool and key handling as `sign --pack`
   (the password of a protected key is asked once, at the terminal):
   ```bash
   backend/target/release/omnia_backend_rust sign --agent agent/omnia-agent/target/x86_64-unknown-linux-musl/release/omnia-agent --version 0.3.0 --platform linux-x86_64
   backend/target/release/omnia_backend_rust sign --agent agent/omnia-agent/target/x86_64-pc-windows-gnu/release/omnia-agent.exe --version 0.3.0 --platform windows-x86_64
   ```
   `--version` is the version the binary reports (`omnia-agent version`) and the one given to
   `agent_dist.sh --sign --version`; a signature made for another version or platform is refused.
   The key comes from `--key`, else `OMNIA_RELEASE_KEY`, else `~/.config/omnia-release/omnia-release-ed25519.pem`
   (owner-only, as above; point it at the reserve key to sign with that). The tool refuses a key that is
   neither the release key nor the reserve key of `signing.rs`, verifies the new signature and writes
   `<binary>.release-sig` next to the binary.
3. Ship each signature with its binary. An Omnia install places them with
   `backend/deploy/agent_dist.sh --linux <binary> --release-sig <binary>.release-sig --windows <binary.exe> --release-sig <binary.exe>.release-sig --sign --version 0.3.0`
   (`docs/AGENT_INSTALL.md`, "Agent updates from Omnia"); Endpoint > Updates then shows each package as
   release-signed. A binary changed after signing (even rebuilt from the same commit) needs a new signature.

To check one by hand, as for a manifest below, with the signed message built first:
`{ printf 'omnia-agent-binary-v2\n0.3.0\nlinux-x86_64\n'; cat omnia-agent; } > omnia-agent.msg`, then
`openssl base64 -d -A -in omnia-agent.release-sig -out omnia-agent.sig.bin` and
`openssl pkeyutl -verify -rawin -pubin -inkey omnia-release.pem -in omnia-agent.msg -sigfile omnia-agent.sig.bin`.

`require_release_signature` (the agents' setting, `docs/AGENT_INSTALL.md`) is off by default in 0.3.0:
agents still install a binary signed only by the server key, with a "not release-signed" warning,
until they install their first release-signed binary: from then on each of those agents requires a
release signature by itself (trust on first release signature), whatever the server says.
**0.4.0 makes it the default**: from that release on, every agent binary must be published with its
release signature, or agents refuse it.

## Checking a release by hand

Anyone can check a downloaded package against the signed manifest (the public key is
`RELEASE_PUBLIC_KEY_B64` in `backend/src/updates/signing.rs`, or `RELEASE_RESERVE_PUBLIC_KEY_B64` for a
release signed with the reserve key):

```bash
KEY_B64='<RELEASE_PUBLIC_KEY_B64>'
{ printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'; printf '%s' "$KEY_B64" | openssl base64 -d -A; } > omnia-release.der
openssl pkey -pubin -inform DER -in omnia-release.der -out omnia-release.pem
openssl base64 -d -A -in omnia-manifest.json.sig -out omnia-manifest.sig.bin
openssl pkeyutl -verify -rawin -pubin -inkey omnia-release.pem -in omnia-manifest.json -sigfile omnia-manifest.sig.bin
sha256sum omnia-*.zip     # compare with the "sha256" values in omnia-manifest.json
```

## Never

- Never put the private key in Git, in the repository folder, in a cloud folder, in a chat or in an
  e-mail. `data/`, `dist/` and `.env` are ignored by Git, but the key does not belong there either.
- Never publish a release that `make_release.sh` / `make_rules_release.sh` did not sign, and never
  upload files by hand next to a release: installations would refuse them, users would not.
- Never reuse a version or a tag: a published version is never replaced; fix it with a new version.
- Never edit a file in `dist/` after signing (publishing refuses it; build again instead).
- Never let an automated agent or CI job run `publish_release.sh --yes` or read the key.
- Never write the key's password on the command line, in a script or in a file next to the key.
- Before each release, check that `frontend/.well-known/security.txt` has a real contact and an
  `Expires` date less than a year ahead (`cargo test --test it security_txt` fails once it has expired).
