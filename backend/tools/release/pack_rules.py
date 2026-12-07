#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""Packs the YARA rules folder into one Omnia rules bundle (format OMNIARB1).

Usage: pack_rules.py --rules-dir backend/rules/yara --version 2026.12 --out dist/rules-2026.12/omnia-rules-2026.12.bundle

Python standard library only. The output is byte-identical to the Rust packer
(`updates::rules_bundle::format::pack_dir`) for the same folder; the format is documented in
`backend/src/updates/rules_bundle/format.rs`:

    b"OMNIARB1" | u32 BE header length | header JSON | mask(deflate(container))

- header: {"version":"YYYY.MM[.N]","sources":[sorted source folders],"files":N}, compact JSON.
- container: the files sorted by path, each u16 BE path length, path, u32 BE data length, data.
  Allowed: <source>/**/*.yar|*.yara, ATTRIBUTION.md (root or source), <source>/LICENSE*.
  Hidden names and symbolic links are skipped, other files too; a rule file that cannot be packed
  (bad name, wrong place, over 4 MB) stops the packer.
- deflate: raw deflate made of stored blocks (no compression): the same bytes on every machine,
  whatever zlib Python was built with, so a published bundle can be rebuilt and compared.
- mask: XOR with SHA-256(b"omnia-rules-mask-v1") || SHA-256(previous block) || ... NOT secrecy:
  it only keeps rule text from sitting in plain on disk, where antivirus programs flag it.

The bundle is NOT signed here: the release tool signs it with the release key. On success one JSON
line goes to stdout: {"version","sources","files","size","sha256","file"}.
"""

import argparse
import hashlib
import json
import os
import re
import struct
import sys

MAGIC = b"OMNIARB1"
MASK_LABEL = b"omnia-rules-mask-v1"
MAX_BUNDLE_BYTES = 64 * 1024 * 1024
MAX_UNPACKED_BYTES = 256 * 1024 * 1024
MAX_FILES = 20_000
MAX_ENTRY_BYTES = 4 * 1024 * 1024
MAX_PATH_BYTES = 255
MAX_SEGMENTS = 8
MAX_SEGMENT_BYTES = 100
MAX_SOURCE_BYTES = 64
MAX_SOURCES = 32
STORED_BLOCK_BYTES = 65_535

SEGMENT = re.compile(r"[A-Za-z0-9._-]+")
SOURCE = re.compile(r"[A-Za-z0-9_-]+")
VERSION_PART = re.compile(r"[0-9]+")


class PackError(Exception):
    pass


def valid_version(version):
    parts = version.split(".")
    return (
        len(parts) in (2, 3)
        and len(parts[0]) == 4
        and len(parts[1]) == 2
        and all(p and len(p) <= 4 and VERSION_PART.fullmatch(p) and p.isascii() for p in parts)
    )


def valid_segment(segment):
    return 0 < len(segment) <= MAX_SEGMENT_BYTES and not segment.startswith(".") and SEGMENT.fullmatch(segment) is not None and segment.isascii()


def entry_kind(path):
    """'rule', 'attribution', or None when the path is not allowed in a bundle."""
    if not path or len(path.encode("utf-8")) > MAX_PATH_BYTES:
        return None
    segments = path.split("/")
    if len(segments) > MAX_SEGMENTS or not all(valid_segment(s) for s in segments):
        return None
    last = segments[-1]
    if len(segments) == 1:
        return "attribution" if last == "ATTRIBUTION.md" else None
    source = segments[0]
    if not (0 < len(source) <= MAX_SOURCE_BYTES and SOURCE.fullmatch(source)):
        return None
    for ext in (".yar", ".yara"):
        if last.endswith(ext) and len(last) > len(ext):
            return "rule"
    if len(segments) == 2 and (last == "ATTRIBUTION.md" or last.startswith("LICENSE")):
        return "attribution"
    return None


def is_rule_name(name):
    return name.endswith(".yar") or name.endswith(".yara")


def collect(rules_dir):
    """[(relative path, bytes)] sorted by path, as the Rust `collect_dir`."""
    entries = []
    for dirpath, dirnames, filenames in os.walk(rules_dir, followlinks=False):
        dirnames[:] = [d for d in dirnames if not d.startswith(".") and not os.path.islink(os.path.join(dirpath, d))]
        rel_dir = os.path.relpath(dirpath, rules_dir)
        prefix = "" if rel_dir == "." else rel_dir.replace(os.sep, "/")
        for name in filenames:
            full = os.path.join(dirpath, name)
            if name.startswith(".") or os.path.islink(full) or not os.path.isfile(full):
                continue
            rel = f"{prefix}/{name}" if prefix else name
            allowed = entry_kind(rel) is not None
            if not allowed and is_rule_name(name):
                raise PackError(f"rule file not allowed in a bundle: {rel}")
            if not allowed:
                continue
            with open(full, "rb") as handle:
                data = handle.read(MAX_ENTRY_BYTES + 1)
            if len(data) > MAX_ENTRY_BYTES:
                raise PackError(f"rule file not allowed in a bundle: {rel}")
            entries.append((rel, data))
    entries.sort(key=lambda e: e[0].encode("utf-8"))
    return entries


def keystream(length):
    blocks = []
    block = hashlib.sha256(MASK_LABEL).digest()
    for _ in range((length + 31) // 32):
        blocks.append(block)
        block = hashlib.sha256(block).digest()
    return b"".join(blocks)[:length]


def mask(data):
    if not data:
        return b""
    return (int.from_bytes(data, "big") ^ int.from_bytes(keystream(len(data)), "big")).to_bytes(len(data), "big")


def deflate_stored(data):
    out = bytearray()
    if not data:
        return bytes([1, 0, 0, 0xFF, 0xFF])
    for offset in range(0, len(data), STORED_BLOCK_BYTES):
        chunk = data[offset : offset + STORED_BLOCK_BYTES]
        final = offset + STORED_BLOCK_BYTES >= len(data)
        out.append(1 if final else 0)
        out += struct.pack("<HH", len(chunk), len(chunk) ^ 0xFFFF)
        out += chunk
    return bytes(out)


def header_json(version, sources, files):
    return json.dumps({"version": version, "sources": sources, "files": files}, separators=(",", ":"), ensure_ascii=True)


def encode(version, entries):
    if not valid_version(version):
        raise PackError(f"version must be YYYY.MM or YYYY.MM.N: {version!r}")
    if not entries or len(entries) > MAX_FILES:
        raise PackError(f"a bundle holds 1 to {MAX_FILES} files, found {len(entries)}")
    total = 0
    rules = 0
    sources = set()
    for path, data in entries:
        kind = entry_kind(path)
        if kind is None:
            raise PackError(f"file not allowed in a bundle: {path}")
        total += 2 + len(path.encode("utf-8")) + 4 + len(data)
        rules += kind == "rule"
        if "/" in path:
            sources.add(path.split("/", 1)[0])
    if total > MAX_UNPACKED_BYTES or len(sources) > MAX_SOURCES:
        raise PackError("the rules are over the bundle limits (256 MB, 32 sources)")
    if rules == 0:
        raise PackError("no rule file found")
    container = bytearray()
    for path, data in entries:
        raw = path.encode("utf-8")
        container += struct.pack(">H", len(raw)) + raw + struct.pack(">I", len(data)) + data
    header = header_json(version, sorted(sources), len(entries)).encode("ascii")
    bundle = MAGIC + struct.pack(">I", len(header)) + header + mask(deflate_stored(bytes(container)))
    if len(bundle) > MAX_BUNDLE_BYTES:
        raise PackError("the bundle is over 64 MB")
    return bundle, sorted(sources)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Pack the YARA rules folder into an Omnia rules bundle (not signed).")
    parser.add_argument("--rules-dir", required=True, help="folder with one sub-folder per rule source (backend/rules/yara)")
    parser.add_argument("--version", required=True, help="rules version, YYYY.MM or YYYY.MM.N")
    parser.add_argument("--out", required=True, help="bundle file to write")
    args = parser.parse_args(argv)
    try:
        if not os.path.isdir(args.rules_dir):
            raise PackError(f"not a folder: {args.rules_dir}")
        entries = collect(args.rules_dir)
        bundle, sources = encode(args.version, entries)
    except (PackError, OSError) as error:
        print(f"pack_rules: {error}", file=sys.stderr)
        return 1
    tmp = args.out + ".tmp"
    with open(tmp, "wb") as handle:
        handle.write(bundle)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, args.out)
    print(json.dumps({
        "version": args.version,
        "sources": sources,
        "files": len(entries),
        "size": len(bundle),
        "sha256": hashlib.sha256(bundle).hexdigest(),
        "file": os.path.basename(args.out),
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
