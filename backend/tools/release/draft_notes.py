#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""Drafts release-notes/<version>.json from the conventional commits since the last v* tag.

    python3 backend/tools/release/draft_notes.py <version> [--since REF] [--force]

The draft has the same English text in all five languages (it, de, en, fr, es), each marked
TODO-translate: make_release.sh refuses notes that still carry the mark, so every release is
reviewed and translated by a person before it is signed. Notes are plain text (never HTML).
Only feat, fix, perf and security commits are listed; merges, docs, tests and chores are left out.
Stdlib only.
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

NOTE_LANGUAGES = ("it", "de", "en", "fr", "es")
TODO_MARK = "TODO-translate"
MAX_NOTE_CHARS = 8_000
VERSION_RE = re.compile(r"^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-[A-Za-z0-9.]{1,20})?$")
COMMIT_RE = re.compile(r"^(?P<type>[a-z]+)(?:\((?P<scope>[^)]*)\))?(?P<breaking>!)?:\s*(?P<text>.+)$")
SECTIONS = (
    ("security", "Security"),
    ("breaking", "Breaking changes"),
    ("feat", "New"),
    ("fix", "Fixes"),
    ("perf", "Performance"),
)
NOTES_DIR = Path(__file__).resolve().parent / "release-notes"


def git(*args, cwd):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


def last_release_tag(cwd):
    try:
        return git("describe", "--tags", "--abbrev=0", "--match", "v*", "HEAD", cwd=cwd).strip() or None
    except subprocess.CalledProcessError:
        return None


def commit_subjects(since, cwd):
    revs = f"{since}..HEAD" if since else "HEAD"
    return [line for line in git("log", "--no-merges", "--format=%s", revs, cwd=cwd).splitlines() if line.strip()]


def classify(subjects):
    groups = {key: [] for key, _ in SECTIONS}
    for subject in subjects:
        match = COMMIT_RE.match(subject.strip())
        if not match:
            continue
        kind, scope, text = match["type"], (match["scope"] or "").lower(), match["text"].strip()
        text = text[:1].upper() + text[1:]
        if kind == "security" or scope == "security":
            groups["security"].append(text)
        elif match["breaking"]:
            groups["breaking"].append(text)
        elif kind in groups:
            groups[kind].append(text)
    return groups


def render(groups, limit=MAX_NOTE_CHARS - len(TODO_MARK) - 2):
    lines = []
    for key, title in SECTIONS:
        if groups[key]:
            lines.append(f"{title}:")
            lines.extend(f"- {item}" for item in groups[key])
            lines.append("")
    text = "\n".join(lines).strip() or "Maintenance release."
    if len(text) > limit:
        cut = text[: limit - 40].rsplit("\n", 1)[0]
        dropped = text[len(cut):].count("\n- ")
        text = f"{cut}\n- ... and {dropped} more changes"
    return text


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("version")
    parser.add_argument("--since", help="git ref to start from (default: the last v* tag, else the whole history)")
    parser.add_argument("--force", action="store_true", help="overwrite an existing notes file")
    args = parser.parse_args(argv)
    if not VERSION_RE.match(args.version):
        print(f"refused: '{args.version}' is not a valid version (MAJOR.MINOR.PATCH[-beta.N], no leading v)", file=sys.stderr)
        return 1
    out = NOTES_DIR / f"{args.version}.json"
    if out.exists() and not args.force:
        print(f"refused: {out} exists (use --force to overwrite it)", file=sys.stderr)
        return 1
    repo = Path(__file__).resolve().parent
    since = args.since or last_release_tag(repo)
    text = render(classify(commit_subjects(since, repo)))
    notes = {lang: f"{TODO_MARK}\n{text}" for lang in NOTE_LANGUAGES}
    NOTES_DIR.mkdir(exist_ok=True)
    out.write_text(json.dumps(notes, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"drafted {out} from the commits since {since or 'the first commit'}; translate the five texts "
          f"and remove every {TODO_MARK} before make_release.sh")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
