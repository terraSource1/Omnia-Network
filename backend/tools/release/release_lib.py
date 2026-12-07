#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""JSON and Rust-constant helpers of the release scripts (stdlib only).

The shell scripts in this folder do the git, build, zip and openssl work; this file reads the
constants they must agree with straight from the Rust sources (so there is one source of truth)
and writes the manifests that `backend/src/updates/manifest.rs` parses. Every check here mirrors
a check of `Manifest::parse` / `RulesManifest::parse`: a manifest this tool writes must parse.

Subcommands (all print to stdout, exit 1 with a message on stderr when refused):
  rust-const [--optional] FILE NAME  value of `pub const NAME: &str = "...";` (--optional: empty if absent)
  payload-paths MANIFEST_RS BIN PAYLOAD_PATHS of manifest.rs, BINARY_NAME replaced by BIN
  check-notes FILE              validates release notes (5 languages, plain text, translated)
  app-manifest ...              writes omnia-manifest.json (see --help)
  rules-manifest ...            writes omnia-rules-manifest.json from a packed bundle
  manifest-get FILE KEY         prints one top-level field (lists one item per line)
  check-assets MANIFEST         every file the manifest names (next to it) has its sha256 and size
"""

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

NOTE_LANGUAGES = ("it", "de", "en", "fr", "es")
MAX_NOTE_CHARS = 8_000
MAX_MANIFEST_BYTES = 256 * 1024
MAX_PACKAGE_BYTES = 300 * 1024 * 1024
MAX_RULES_BUNDLE_BYTES = 64 * 1024 * 1024
TODO_MARK = "TODO-translate"
BUNDLE_MAGIC = b"OMNIARB1"
MAX_BUNDLE_HEADER = 64 * 1024

VERSION_RE = re.compile(r"^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-[A-Za-z0-9.]{1,20})?$")
RULES_VERSION_RE = re.compile(r"^[0-9]{4}\.[0-9]{2}(\.[0-9]{1,4})?$")
PLATFORM_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
SOURCE_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
HTML_TAG_RE = re.compile(r"<\s*/?\s*[A-Za-z!]")


class Refused(Exception):
    pass


def rust_const(path, name, optional=False):
    text = Path(path).read_text(encoding="utf-8")
    match = re.search(r'pub const ' + re.escape(name) + r': &str = "([^"]*)";', text)
    if not match:
        if optional:
            return ""
        raise Refused(f"{name} not found in {path}")
    return match.group(1)


def payload_paths(manifest_rs, binary):
    text = Path(manifest_rs).read_text(encoding="utf-8")
    match = re.search(r"pub const PAYLOAD_PATHS: \[&str; (\d+)\] = \[(.*?)\];", text, re.S)
    if not match:
        raise Refused(f"PAYLOAD_PATHS not found in {manifest_rs}")
    items = []
    for raw in match.group(2).split(","):
        item = raw.strip()
        if not item:
            continue
        if item == "BINARY_NAME":
            items.append(binary)
        elif item.startswith('"') and item.endswith('"'):
            items.append(item[1:-1])
        else:
            raise Refused(f"unexpected PAYLOAD_PATHS item {item!r}")
    if len(items) != int(match.group(1)):
        raise Refused("PAYLOAD_PATHS length does not match its declaration")
    for item in items:
        if item.startswith("/") or ".." in item.split("/"):
            raise Refused(f"unsafe payload path {item!r}")
    return items


def load_notes(path):
    try:
        notes = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise Refused(f"release notes missing: {path} (draft them with draft_notes.py)") from None
    except (ValueError, UnicodeDecodeError) as exc:
        raise Refused(f"release notes are not valid JSON: {path}: {exc}") from None
    if not isinstance(notes, dict):
        raise Refused("release notes must be a JSON object of language -> text")
    missing = [lang for lang in NOTE_LANGUAGES if lang not in notes]
    if missing:
        raise Refused(f"release notes miss the languages: {', '.join(missing)}")
    extra = sorted(set(notes) - set(NOTE_LANGUAGES))
    if extra:
        raise Refused(f"release notes have unknown keys: {', '.join(extra)}")
    for lang in NOTE_LANGUAGES:
        text = notes[lang]
        if not isinstance(text, str) or not text.strip():
            raise Refused(f"release notes [{lang}] are empty")
        if len(text) > MAX_NOTE_CHARS:
            raise Refused(f"release notes [{lang}] are longer than {MAX_NOTE_CHARS} characters")
        if TODO_MARK in text:
            raise Refused(f"release notes [{lang}] still contain {TODO_MARK}: translate and review them")
        if HTML_TAG_RE.search(text):
            raise Refused(f"release notes [{lang}] contain HTML; notes are plain text")
    return {lang: notes[lang] for lang in NOTE_LANGUAGES}


def write_json(path, value):
    data = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if len(data) > MAX_MANIFEST_BYTES:
        raise Refused(f"manifest larger than {MAX_MANIFEST_BYTES} bytes")
    Path(path).write_bytes(data)


def parse_asset(spec):
    parts = spec.split(":")
    if len(parts) != 3:
        raise Refused(f"--asset wants PLATFORM:FILE_PATH:SHA256, got {spec!r}")
    platform, file_path, sha = parts
    size = Path(file_path).stat().st_size
    return platform, Path(file_path).name, sha, size


def app_manifest(args):
    if not VERSION_RE.match(args.version):
        raise Refused(f"invalid version {args.version!r}")
    if args.channel not in ("stable", "beta"):
        raise Refused(f"invalid channel {args.channel!r}")
    if not DATE_RE.match(args.published_at):
        raise Refused(f"invalid date {args.published_at!r}")
    if not args.asset:
        raise Refused("a release needs at least one package")
    assets = []
    for spec in args.asset:
        platform, name, sha, size = parse_asset(spec)
        if not PLATFORM_RE.match(platform) or name != f"omnia-{args.version}-{platform}.zip":
            raise Refused(f"bad package name {name!r} for platform {platform!r}")
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise Refused(f"bad sha256 for {name}")
        if not 0 < size <= MAX_PACKAGE_BYTES:
            raise Refused(f"{name} is empty or larger than {MAX_PACKAGE_BYTES} bytes")
        assets.append({"platform": platform, "file": name, "sha256": sha, "size": size})
    manifest = {
        "schema": 1,
        "version": args.version,
        "channel": args.channel,
        "published_at": args.published_at,
        "security": args.security,
        "notes": load_notes(args.notes),
        "assets": assets,
    }
    write_json(args.out, manifest)


def bundle_header(path):
    """The plain header of an OMNIARB1 bundle: magic, u32 BE length, JSON (rules_bundle.rs)."""
    with open(path, "rb") as fh:
        head = fh.read(12)
        if len(head) != 12 or head[:8] != BUNDLE_MAGIC:
            raise Refused(f"{path} is not an OMNIARB1 bundle")
        (length,) = struct.unpack(">I", head[8:])
        if not 0 < length <= MAX_BUNDLE_HEADER:
            raise Refused(f"{path}: bad header length {length}")
        raw = fh.read(length)
    try:
        header = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise Refused(f"{path}: header is not JSON") from None
    if not isinstance(header, dict):
        raise Refused(f"{path}: header is not a JSON object")
    return header


def rules_manifest(args):
    if not RULES_VERSION_RE.match(args.version):
        raise Refused(f"invalid rules version {args.version!r} (YYYY.MM or YYYY.MM.N)")
    if not DATE_RE.match(args.published_at):
        raise Refused(f"invalid date {args.published_at!r}")
    bundle = Path(args.bundle)
    if bundle.name != f"omnia-rules-{args.version}.bundle":
        raise Refused(f"bundle must be named omnia-rules-{args.version}.bundle")
    size = bundle.stat().st_size
    if not 0 < size <= MAX_RULES_BUNDLE_BYTES:
        raise Refused(f"bundle is empty or larger than {MAX_RULES_BUNDLE_BYTES} bytes")
    header = bundle_header(bundle)
    if header.get("version") != args.version:
        raise Refused(f"bundle header version {header.get('version')!r} is not {args.version!r}")
    sources = header.get("sources")
    if (not isinstance(sources, list) or not 0 < len(sources) <= 32
            or not all(isinstance(s, str) and SOURCE_RE.match(s) for s in sources)):
        raise Refused(f"bundle header has bad sources {sources!r}")
    if not isinstance(header.get("files"), int) or header["files"] <= 0:
        raise Refused("bundle header says it holds no files")
    manifest = {
        "schema": 1,
        "version": args.version,
        "published_at": args.published_at,
        "file": bundle.name,
        "sha256": hashlib.sha256(bundle.read_bytes()).hexdigest(),
        "size": size,
        "sources": sources,
    }
    write_json(args.out, manifest)


def manifest_get(path, key):
    value = json.loads(Path(path).read_text(encoding="utf-8")).get(key)
    if isinstance(value, list):
        for item in value:
            print(item["file"] if isinstance(item, dict) else item)
    elif isinstance(value, bool):
        print("true" if value else "false")
    elif value is not None:
        print(value)


def check_assets(path):
    manifest_path = Path(path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = manifest["assets"] if "assets" in manifest else [manifest]
    for entry in entries:
        name = entry["file"]
        if "/" in name or "\\" in name or name.startswith("."):
            raise Refused(f"unsafe file name {name!r} in the manifest")
        file_path = manifest_path.parent / name
        if not file_path.is_file():
            raise Refused(f"{name} named by the manifest is missing")
        if file_path.stat().st_size != entry["size"]:
            raise Refused(f"{name}: size differs from the manifest")
        if hashlib.sha256(file_path.read_bytes()).hexdigest() != entry["sha256"]:
            raise Refused(f"{name}: sha256 differs from the manifest")
        print(name)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("rust-const")
    p.add_argument("--optional", action="store_true")
    p.add_argument("file")
    p.add_argument("name")
    p = sub.add_parser("payload-paths")
    p.add_argument("manifest_rs")
    p.add_argument("binary")
    p = sub.add_parser("check-notes")
    p.add_argument("file")
    p = sub.add_parser("app-manifest")
    p.add_argument("--version", required=True)
    p.add_argument("--channel", required=True)
    p.add_argument("--security", action="store_true")
    p.add_argument("--notes", required=True)
    p.add_argument("--published-at", required=True)
    p.add_argument("--asset", action="append", default=[], help="PLATFORM:FILE_PATH:SHA256 (repeat)")
    p.add_argument("--out", required=True)
    p = sub.add_parser("rules-manifest")
    p.add_argument("--version", required=True)
    p.add_argument("--bundle", required=True)
    p.add_argument("--published-at", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("manifest-get")
    p.add_argument("file")
    p.add_argument("key")
    p = sub.add_parser("check-assets")
    p.add_argument("manifest")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "rust-const":
            print(rust_const(args.file, args.name, args.optional))
        elif args.cmd == "payload-paths":
            print("\n".join(payload_paths(args.manifest_rs, args.binary)))
        elif args.cmd == "check-notes":
            load_notes(args.file)
        elif args.cmd == "app-manifest":
            app_manifest(args)
        elif args.cmd == "rules-manifest":
            rules_manifest(args)
        elif args.cmd == "manifest-get":
            manifest_get(args.file, args.key)
        elif args.cmd == "check-assets":
            check_assets(args.manifest)
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
