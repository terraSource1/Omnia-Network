#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""Writes the plain (uncompressed) USTAR file an offline import reads: the given files under their
base names, in the order given, owner 0, mode 0644, time 0, so the same files always give the same
bytes. Omnia reads it with a strict reader (backend/src/updates/rules_bundle/tar.rs): regular files
with plain names only. Stdlib only.

  make_offline_tar.py --out omnia-rules-2026.12.tar omnia-rules-2026.12.bundle omnia-rules-2026.12.bundle.sig
"""

import argparse
import os
import re
import sys
import tarfile
from pathlib import Path

NAME_RE = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}$")


class Refused(Exception):
    pass


def build(out, files):
    paths = [Path(f) for f in files]
    names = [p.name for p in paths]
    if not paths:
        raise Refused("no file to put in the tar")
    for path, name in zip(paths, names):
        if not NAME_RE.match(name):
            raise Refused(f"{name!r} is not a plain file name")
        if not path.is_file() or path.is_symlink():
            raise Refused(f"{path} is not a regular file")
    if len(set(names)) != len(names):
        raise Refused("two files with the same name")
    out = Path(out)
    tmp = out.with_name(out.name + ".tmp")
    try:
        with tarfile.open(tmp, "w", format=tarfile.USTAR_FORMAT) as tar:
            for path, name in zip(paths, names):
                info = tarfile.TarInfo(name)
                info.size = path.stat().st_size
                info.mode = 0o644
                info.mtime = 0
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                with open(path, "rb") as fh:
                    tar.addfile(info, fh)
        os.replace(tmp, out)
    finally:
        if tmp.exists():
            tmp.unlink()


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", required=True)
    parser.add_argument("files", nargs="+")
    args = parser.parse_args(argv)
    try:
        build(args.out, args.files)
    except (Refused, OSError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
