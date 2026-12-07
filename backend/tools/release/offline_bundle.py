#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""Offline bundles of an app release (stdlib only), for servers without Internet.

One bundle per platform, `omnia-update-<version>-<platform>.tar`: an uncompressed ustar archive of
exactly `omnia-manifest.json`, `omnia-manifest.json.sig` and that platform's package, in this order,
with fixed metadata (mode 644, owner 0, the manifest's `published_at` as time), so the same release
folder always gives the same bytes. The program reads it in `backend/src/updates/import/bundle.rs`
and verifies it exactly like an online update. Nothing here signs or publishes anything.

Subcommands (exit 1 with a message on stderr when refused):
  build DIR   writes the bundles next to the release files of DIR (refuses existing ones)
  check DIR   every bundle in DIR is exactly what `build` makes from the files of DIR
"""

import argparse
import hashlib
import json
import re
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

MANIFEST = "omnia-manifest.json"
SIGNATURE = MANIFEST + ".sig"
BUNDLE_RE = re.compile(r"^omnia-update-(.+)\.tar$")


class Refused(Exception):
    pass


def load_manifest(folder):
    path = folder / MANIFEST
    if not path.is_file() or not (folder / SIGNATURE).is_file():
        raise Refused(f"{folder} has no {MANIFEST} and {SIGNATURE}: not a finished app release")
    manifest = json.loads(path.read_text(encoding="utf-8"))
    for asset in manifest["assets"]:
        name = asset["file"]
        if "/" in name or "\\" in name or name.startswith("."):
            raise Refused(f"unsafe file name {name!r} in the manifest")
        package = folder / name
        if not package.is_file():
            raise Refused(f"{name} named by the manifest is missing")
        if package.stat().st_size != asset["size"] or sha256_of(package) != asset["sha256"]:
            raise Refused(f"{name} does not match the manifest (size or sha256)")
    return manifest


def sha256_of(path):
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def bundle_name(version, platform):
    return f"omnia-update-{version}-{platform}.tar"


def write_bundle(folder, manifest, asset, out):
    mtime = int(datetime.strptime(manifest["published_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    with tarfile.open(out, "w", format=tarfile.USTAR_FORMAT) as tar:
        for name in (MANIFEST, SIGNATURE, asset["file"]):
            path = folder / name
            info = tarfile.TarInfo(name)
            info.size = path.stat().st_size
            info.mtime = mtime
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            with path.open("rb") as fh:
                tar.addfile(info, fh)


def build(folder):
    manifest = load_manifest(folder)
    for asset in manifest["assets"]:
        out = folder / bundle_name(manifest["version"], asset["platform"])
        if out.exists():
            raise Refused(f"{out.name} already exists")
        part = out.with_name(out.name + ".part")
        write_bundle(folder, manifest, asset, part)
        part.rename(out)
        print(out.name)


def check(folder):
    manifest = load_manifest(folder)
    expected = {bundle_name(manifest["version"], a["platform"]): a for a in manifest["assets"]}
    found = sorted(p.name for p in folder.iterdir() if BUNDLE_RE.match(p.name))
    if found != sorted(expected):
        raise Refused(f"bundles in {folder}: {found}, expected {sorted(expected)}")
    with tempfile.TemporaryDirectory() as work:
        for name, asset in sorted(expected.items()):
            fresh = Path(work) / name
            write_bundle(folder, manifest, asset, fresh)
            if sha256_of(fresh) != sha256_of(folder / name):
                raise Refused(f"{name} is not the bundle of the signed release files")
            print(name)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("cmd", choices=("build", "check"))
    parser.add_argument("folder")
    args = parser.parse_args(argv)
    folder = Path(args.folder)
    try:
        if args.cmd == "build":
            build(folder)
        else:
            check(folder)
    except (Refused, OSError, KeyError, ValueError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
