# Release fixtures (TEST key only)

Made by the release tool itself (`backend/tools/release/`) in a throwaway repository, signed with a
TEST key whose seed is 32 bytes of value 11: `ed25519_dalek::SigningKey::from_bytes(&[11u8; 32])`.
Its public key is `test_public_key.b64`. The real release key never signs anything here, and the
program (`signing::verify`) refuses these signatures.

| File | What it is |
|---|---|
| `omnia-manifest.json` + `.sig` | app release 1.2.0, channel stable, two packages |
| `omnia-1.2.0-linux-x86_64.zip`, `omnia-1.2.0-windows-x86_64.zip` | tiny packages with the `PAYLOAD_PATHS` layout (fake binary at the root) |
| `omnia-update-1.2.0-linux-x86_64.tar`, `omnia-update-1.2.0-windows-x86_64.tar` | offline bundles of that release (`offline_bundle.py`), read by `updates::import::bundle` |
| `omnia-rules-manifest.json` + `.sig` | rules release 2026.12 |
| `omnia-rules-2026.12.bundle` + `.sig` | placeholder bundle: a real `OMNIARB1` header, but the payload is NOT a valid container; use it for manifest and signature tests only |
| `test_public_key.b64` | public half of the TEST key (raw 32 bytes, base64) |

Checked by `backend/tests/release_fixtures.rs` (Rust parsers and signature check) and
`backend/tests/test_release_tools.py` (openssl). To rebuild them after a format change:

```bash
python backend/tests/test_release_tools.py --write-fixtures
```

`published_at` changes on every rebuild; the signatures are deterministic (Ed25519).
