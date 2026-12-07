#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# Writes the CycloneDX 1.5 SBOMs (software bills of materials) of a release into <out_dir>:
#   omnia-backend-<target>.cdx.json   Rust server binary (cargo-cyclonedx, build dependencies left out)
#   omnia-agent-<target>.cdx.json     endpoint agent (cargo-cyclonedx)
#   omnia-frontend-vendor.cdx.json    JavaScript bundled in frontend/js/vendor/
#   THIRD_PARTY_LICENSES-<binary>.html licence texts of the shipped crates (cargo-about, when installed)
#
#   backend/tools/make_sbom.sh <out_dir>
#
# Needs: cargo-cyclonedx (cargo install cargo-cyclonedx --locked), python3; optional cargo-about
# (cargo install cargo-about --locked --features cli). Reads Cargo.lock offline, builds nothing,
# publishes nothing. Local paths of the build machine are replaced by "/omnia" in the output.
# Environment: SBOM_TARGETS (default "x86_64-unknown-linux-gnu x86_64-pc-windows-gnu").
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TARGETS="${SBOM_TARGETS:-x86_64-unknown-linux-gnu x86_64-pc-windows-gnu}"

die() {
    printf 'refused: %s\n' "$*" >&2
    exit 1
}

[[ $# -eq 1 ]] || { echo "usage: $0 <out_dir>" >&2; exit 2; }
OUT="$1"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
command -v python3 >/dev/null || die "'python3' is not installed"
cargo cyclonedx --version >/dev/null 2>&1 || die "cargo-cyclonedx is not installed: cargo install cargo-cyclonedx --locked"

# cargo-cyclonedx writes next to Cargo.toml: write under a unique name, then move it out.
TMP_NAME="omnia-sbom-tmp-$$"
cleanup() {
    rm -f "$ROOT/backend/$TMP_NAME.json" "$ROOT/agent/omnia-agent/$TMP_NAME.json"
}
trap cleanup EXIT

# Replaces the repository path of this machine (purl download_url, bom-ref) with "/omnia".
neutral_paths() {
    python3 -I - "$1" "$ROOT" <<'PY'
import sys
path, root = sys.argv[1], sys.argv[2]
with open(path, encoding="utf-8") as f:
    text = f.read()
with open(path, "w", encoding="utf-8") as f:
    f.write(text.replace(root, "/omnia"))
PY
}

rust_sbom() { # <label> <manifest dir> <target>
    local label="$1" dir="$2" target="$3"
    (cd "$ROOT/$dir" && cargo cyclonedx --format json --spec-version 1.5 --no-build-deps \
        --target "$target" --override-filename "$TMP_NAME" --quiet)
    mv "$ROOT/$dir/$TMP_NAME.json" "$OUT/omnia-$label-$target.cdx.json"
    neutral_paths "$OUT/omnia-$label-$target.cdx.json"
    echo "wrote $OUT/omnia-$label-$target.cdx.json"
}

for target in $TARGETS; do
    rust_sbom backend backend "$target"
    rust_sbom agent agent/omnia-agent "$target"
done

# Vendored JavaScript: name, version, licence and purl as listed in THIRD_PARTY_NOTICES.md
# section 1; the version must still be the one written in the file.
python3 -I - "$ROOT" "$OUT/omnia-frontend-vendor.cdx.json" <<'PY'
import hashlib, json, os, sys, uuid, datetime

root, out = sys.argv[1], sys.argv[2]
vendor = os.path.join(root, "frontend", "js", "vendor")
# file -> (name, version, licence, text that proves the version)
KNOWN = {
    "three.min.js": ("three", "0.128.0", "MIT", 'const e="128"'),
    "3d-force-graph.min.js": ("3d-force-graph", "1.80.1", "MIT", "Version 1.80.1 3d-force-graph"),
    "three-spritetext.min.js": ("three-spritetext", "1.10.0", "MIT", "Version 1.10.0 three-spritetext"),
}
files = sorted(f for f in os.listdir(vendor) if f.endswith(".js"))
unknown = [f for f in files if f not in KNOWN]
if unknown:
    sys.exit(f"refused: vendored files missing from make_sbom.sh: {unknown}")
components = []
for name in files:
    package, version, licence, proof = KNOWN[name]
    data = open(os.path.join(vendor, name), "rb").read()
    if proof.encode() not in data[:200_000]:
        sys.exit(f"refused: {name} is no longer {package} {version}; update make_sbom.sh and THIRD_PARTY_NOTICES.md")
    components.append({
        "type": "library",
        "bom-ref": f"pkg:npm/{package}@{version}",
        "name": package,
        "version": version,
        "licenses": [{"license": {"id": licence}}],
        "purl": f"pkg:npm/{package}@{version}",
        "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}],
        "properties": [{"name": "omnia:file", "value": f"frontend/js/vendor/{name}"}],
    })
bom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": f"urn:uuid:{uuid.uuid4()}",
    "version": 1,
    "metadata": {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "component": {
            "type": "application",
            "bom-ref": "omnia-frontend",
            "name": "omnia-frontend",
            "licenses": [{"expression": "AGPL-3.0-only"}],
        },
    },
    "components": components,
    "dependencies": [{"ref": "omnia-frontend", "dependsOn": [c["bom-ref"] for c in components]}],
}
with open(out, "w", encoding="utf-8") as f:
    json.dump(bom, f, indent=2)
    f.write("\n")
print(f"wrote {out}")
PY

# Licence texts of the shipped crates (dev dependencies left out), one page per binary.
if cargo about --version >/dev/null 2>&1; then
    for pair in backend:backend agent:agent/omnia-agent; do
        label="${pair%%:*}" dir="${pair#*:}"
        page="$OUT/THIRD_PARTY_LICENSES-$label.html"
        (cd "$ROOT/$dir" && cargo about generate --offline --locked --fail -c "$ROOT/backend/about.toml" \
            -m Cargo.toml "$ROOT/backend/about.hbs" -o "$page")
        neutral_paths "$page"
        echo "wrote $page"
    done
else
    echo "warning: cargo-about is not installed, THIRD_PARTY_LICENSES-*.html not written" >&2
    echo "         cargo install cargo-about --locked --features cli" >&2
fi
