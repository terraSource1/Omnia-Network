# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""Release tool (backend/tools/release/): build, pack, sign and refuse, in throwaway git repositories
with throwaway Ed25519 keys. The real release key (~/.config/omnia-release/) is never read: HOME
points at a temp folder and every run passes OMNIA_RELEASE_KEY. No cargo build runs here
(OMNIA_RELEASE_SKIP_BUILD=1 with fake binaries), cargo is a fake that records its arguments (the
`cargo deny` gate) and nothing is published (gh is a fake that records its arguments).

`python backend/tests/test_release_tools.py --write-fixtures` rebuilds backend/tests/fixtures/updates/
with the fixed TEST key (seed bytes 11), see the README there.
"""

import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS = REPO_ROOT / "backend" / "tools" / "release"
FIXTURES = REPO_ROOT / "backend" / "tests" / "fixtures" / "updates"
TOOL_FILES = ("release_lib.py", "release_common.sh", "make_release.sh", "build_release_binaries.sh", "make_rules_release.sh",
              "publish_release.sh", "draft_notes.py", "offline_bundle.py", "make_offline_bundles.sh", "make_offline_tar.py")
NOTES = {"it": "Correzioni", "de": "Korrekturen", "en": "Fixes", "fr": "Corrections", "es": "Correcciones"}
ED25519_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
FIXTURE_SEED = bytes([11]) * 32
FAKE_BINARY = b"#!/bin/sh\necho omnia-test-binary\n"
FAKE_AGENT = b"MZ omnia-test-agent\n"
PAYLOAD_TREE = {
    "frontend/index.html": "<!doctype html><title>Omnia</title>\n",
    "frontend/js/app.js": "console.info('omnia');\n",
    "backend/rules/yara/omnia/fixture.yar": "rule omnia_fixture { condition: false }\n",
    "backend/tools/omnia_server_agent.py": "print('agent')\n",
    "backend/deploy/config/guardrails/config.yml": "rails: []\n",
}
# extra committed files the Windows install kit takes besides the update payload
KIT_TREE = {
    "backend/deploy/windows/install_service.ps1": "# install\n",
    "backend/deploy/windows/uninstall_service.ps1": "# uninstall\n",
    "backend/deploy/README-platforms.md": "# platforms\n",
    "LICENSE": "AGPL\n",
    "NOTICE": "notice\n",
    "THIRD_PARTY_NOTICES.md": "# third party\n",
}
KIT_NAME = "omnia-1.2.0-windows-x86_64-install.zip"
STAND_IN_PACKER = '''
import argparse, json, struct
p = argparse.ArgumentParser()
p.add_argument("--version"); p.add_argument("--rules-dir"); p.add_argument("--out")
a = p.parse_args()
header = json.dumps({"version": a.version, "sources": ["omnia", "malpedia"], "files": 2}).encode()
with open(a.out, "wb") as fh:
    fh.write(b"OMNIARB1" + struct.pack(">I", len(header)) + header + b"stand-in payload, not a real container")
'''

pytestmark = pytest.mark.skipif(
    any(shutil.which(tool) is None for tool in ("git", "openssl", "zip", "bash", "sha256sum")),
    reason="git, openssl, zip and bash are needed")


# ---- helpers ---------------------------------------------------------------------------------------

def sh(args, cwd=None, env=None, check=True, **kwargs):
    return subprocess.run(args, cwd=cwd, env=env, check=check, capture_output=True, text=True, **kwargs)


def generate_key(path, seed=None):
    if seed is None:
        sh(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(path)])
    else:
        der = path.with_suffix(".der")
        der.write_bytes(ED25519_PKCS8_PREFIX + seed)
        sh(["openssl", "pkey", "-inform", "DER", "-in", str(der), "-out", str(path)])
        der.unlink()
    path.chmod(0o600)
    return path


def public_b64(key):
    der = subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"],
                         check=True, capture_output=True).stdout
    return base64.b64encode(der[-32:]).decode()


def openssl_verify(key, file):
    """Verifies FILE.sig with openssl pkeyutl -verify and the public half of KEY."""
    pub = file.parent / "verify-public.pem"
    sh(["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(pub)])
    raw = file.parent / "verify-sig.bin"
    raw.write_bytes(base64.b64decode(Path(str(file) + ".sig").read_text()))
    result = sh(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(pub), "-in", str(file),
                 "-sigfile", str(raw)], check=False)
    pub.unlink()
    raw.unlink()
    return result.returncode == 0 and "Signature Verified Successfully" in result.stdout


def protect_key(key, out, password):
    """A password-protected copy of KEY (PKCS#8 encrypted, as release_keys.sh writes it)."""
    sh(["openssl", "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-scrypt", "-passout", "stdin",
        "-in", str(key), "-out", str(out)], input=password + "\n")
    out.chmod(0o600)
    return out


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Project:
    """A throwaway copy of the parts of the repository the release tool reads."""

    def __init__(self, root, home, key, embedded_public, reserve_public=None):
        self.root, self.home, self.key = root, home, key
        self.root.mkdir(parents=True)
        self.home.mkdir(parents=True, exist_ok=True)
        (root / "backend" / "tools" / "release" / "release-notes").mkdir(parents=True)
        for name in TOOL_FILES:
            shutil.copy2(TOOLS / name, root / "backend" / "tools" / "release" / name)
        updates = root / "backend" / "src" / "updates"
        updates.mkdir(parents=True)
        shutil.copy2(REPO_ROOT / "backend" / "src" / "updates" / "manifest.rs", updates / "manifest.rs")
        shutil.copy2(REPO_ROOT / "backend" / "src" / "updates" / "releases.rs", updates / "releases.rs")
        signing = f'pub const RELEASE_PUBLIC_KEY_B64: &str = "{embedded_public}";\n'
        if reserve_public is not None:
            signing += f'pub const RELEASE_RESERVE_PUBLIC_KEY_B64: &str = "{reserve_public}";\n'
        (updates / "signing.rs").write_text(signing)
        self.write("backend/Cargo.toml", '[package]\nname = "omnia_backend_rust"\nversion = "1.2.0"\n')
        for rel, text in {**PAYLOAD_TREE, **KIT_TREE}.items():
            self.write(rel, text)
        self.write("agent/omnia-agent/deny.toml", "[advisories]\n")
        self.write(".gitignore", "dist/\nbackend/target/\n")
        self.write_notes("1.2.0", NOTES)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "release-test@example.invalid")
        self.git("config", "user.name", "Release Test")
        self.git("config", "commit.gpgsign", "false")
        self.commit("feat: first")
        self.fake_binary("linux-x86_64")
        bin_dir = home / "bin"
        bin_dir.mkdir(exist_ok=True)
        (bin_dir / "gh").write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > "{home}/gh-called"\n')
        (bin_dir / "gh").chmod(0o755)
        (bin_dir / "cargo").write_text(
            f'#!/bin/sh\nprintf "%s|%s\\n" "$(pwd)" "$*" >> "{home}/cargo-called"\nexit "${{FAKE_CARGO_EXIT:-0}}"\n')
        (bin_dir / "cargo").chmod(0o755)

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def write_notes(self, version, notes):
        self.write(f"backend/tools/release/release-notes/{version}.json", json.dumps(notes, ensure_ascii=False))

    def git(self, *args):
        return sh(["git", *args], cwd=self.root, env=self.env()).stdout

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def fake_binary(self, platform):
        rel = {"linux-x86_64": "release/omnia_backend_rust",
               "windows-x86_64": "x86_64-pc-windows-gnu/release/omnia_backend_rust.exe"}[platform]
        path = self.root / "backend" / "target" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(FAKE_BINARY)
        if platform == "windows-x86_64":
            (path.parent / "omnia-agent.exe").write_bytes(FAKE_AGENT)

    def env(self, **extra):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("OMNIA_", "CARGO_TARGET_DIR", "GIT_"))}
        env.update(HOME=str(self.home), PATH=f"{self.home / 'bin'}:{os.environ['PATH']}",
                   OMNIA_RELEASE_KEY=str(self.key), OMNIA_RELEASE_SKIP_BUILD="1",
                   CARGO_TARGET_DIR=str(self.root / "backend" / "target"), GIT_CONFIG_NOSYSTEM="1")
        env.update(extra)
        return env

    def run(self, script, *args, **env):
        return sh(["bash", str(self.root / "backend" / "tools" / "release" / script), *args],
                  cwd=self.root, env=self.env(**env), check=False)

    def run_with_password(self, password, script, *args, **env):
        """SCRIPT with the key's password on standard input (OMNIA_RELEASE_PASS_STDIN=1)."""
        return sh(["bash", str(self.root / "backend" / "tools" / "release" / script), *args],
                  cwd=self.root, env=self.env(OMNIA_RELEASE_PASS_STDIN="1", **env), check=False,
                  input=password + "\n")

    def dist(self, name):
        return self.root / "dist" / name


@pytest.fixture
def project(tmp_path):
    keys = tmp_path / "keys"
    keys.mkdir()
    key = generate_key(keys / "test-release.pem")
    return Project(tmp_path / "repo", tmp_path / "home", key, public_b64(key))


def refused(result, text):
    assert result.returncode != 0, result.stdout + result.stderr
    assert text in result.stderr, result.stderr
    return True


# ---- app releases ------------------------------------------------------------------------------------

def test_release_is_packed_signed_and_verifiable(project):
    project.fake_binary("windows-x86_64")
    result = project.run("make_release.sh", "1.2.0")
    assert result.returncode == 0, result.stderr
    out = project.dist("1.2.0")
    manifest_path = out / "omnia-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert list(manifest) == ["schema", "version", "channel", "published_at", "security", "notes", "assets"]
    assert manifest["schema"] == 1 and manifest["version"] == "1.2.0" and manifest["channel"] == "stable"
    assert manifest["security"] is False and manifest["notes"] == NOTES
    assert [a["platform"] for a in manifest["assets"]] == ["linux-x86_64", "windows-x86_64"]
    sig = Path(str(manifest_path) + ".sig").read_text()
    assert len(sig) == 88 and "\n" not in sig
    assert openssl_verify(project.key, manifest_path)
    for asset, binary in zip(manifest["assets"], ("omnia_backend_rust", "omnia_backend_rust.exe")):
        package = out / asset["file"]
        assert asset["file"] == f"omnia-1.2.0-{asset['platform']}.zip"
        assert asset["sha256"] == sha256(package) and asset["size"] == package.stat().st_size
        with zipfile.ZipFile(package) as zf:
            names = zf.namelist()
            assert names == sorted(names)
            assert set(names) == {binary, *PAYLOAD_TREE}, names
            assert zf.read(binary) == FAKE_BINARY
            assert (zf.getinfo(binary).external_attr >> 16) & 0o777 == 0o755
    sums = (out / "SHA256SUMS").read_text()
    assert f"{sha256(manifest_path)}  omnia-manifest.json" in sums
    assert "SHA256SUMS" not in sums and "BUILD_INFO" not in sums and len(sums.splitlines()) == 7
    assert f"{sha256(out / KIT_NAME)}  {KIT_NAME}" in sums
    assert KIT_NAME not in manifest_path.read_text(), "the kit is not an update package"
    sh(["sha256sum", "--check", "--quiet", "SHA256SUMS"], cwd=out)
    info = (out / "BUILD_INFO").read_text()
    assert f"commit={project.git('rev-parse', 'HEAD').strip()}" in info
    assert "skipped linux-aarch64" in result.stderr and "nothing was published" in result.stderr


def test_windows_install_kit_holds_the_server_the_scripts_and_the_agent(project):
    project.fake_binary("windows-x86_64")
    assert project.run("make_release.sh", "1.2.0").returncode == 0
    with zipfile.ZipFile(project.dist("1.2.0") / KIT_NAME) as zf:
        names = zf.namelist()
        assert names == sorted(names)
        assert set(names) == {"Omnia/bin/omnia_backend_rust.exe", "Omnia/agent_dist/windows-x86_64/omnia-agent.exe",
                              *(f"Omnia/{rel}" for rel in {**PAYLOAD_TREE, **KIT_TREE})}, names
        assert zf.read("Omnia/bin/omnia_backend_rust.exe") == FAKE_BINARY
        assert zf.read("Omnia/agent_dist/windows-x86_64/omnia-agent.exe") == FAKE_AGENT
    first = sha256(project.dist("1.2.0") / KIT_NAME)
    shutil.rmtree(project.root / "dist")
    assert project.run("make_release.sh", "1.2.0").returncode == 0
    assert sha256(project.dist("1.2.0") / KIT_NAME) == first, "the same commit gives the same kit"


def test_windows_build_without_the_agent_is_refused(project):
    project.fake_binary("windows-x86_64")
    (project.root / "backend/target/x86_64-pc-windows-gnu/release/omnia-agent.exe").unlink()
    assert refused(project.run("make_release.sh", "1.2.0"), "no Windows endpoint agent")


def test_cargo_deny_runs_in_backend_and_agent_and_a_failure_stops_the_release(project):
    assert project.run("make_release.sh", "1.2.0").returncode == 0
    calls = (project.home / "cargo-called").read_text().splitlines()
    gate = "deny -L error check advisories bans licenses sources"
    assert calls == [f"{project.root / 'backend'}|{gate}", f"{project.root / 'agent/omnia-agent'}|{gate}"], calls
    shutil.rmtree(project.root / "dist")
    assert refused(project.run("make_release.sh", "1.2.0", FAKE_CARGO_EXIT="1"), "cargo deny check failed in backend/")
    assert not project.dist("1.2.0").exists()


def test_a_binary_holding_the_home_folder_path_is_refused(project):
    path = project.root / "backend/target/release/omnia_backend_rust"
    path.write_bytes(FAKE_BINARY + f"panic at {project.home}/.cargo/registry/src/x.rs".encode())
    assert refused(project.run("make_release.sh", "1.2.0"), "contains the path")


def test_build_record_must_match_the_commit_and_names_the_platforms(project):
    project.fake_binary("windows-x86_64")
    stamp = project.root / "backend/target/omnia-release-build.txt"
    stamp.write_text("commit=0123456789abcdef\nplatforms=linux-x86_64 windows-x86_64\n")
    assert refused(project.run("make_release.sh", "1.2.0"), "built from another commit")
    commit = project.git("rev-parse", "HEAD").strip()
    stamp.write_text(f"commit={commit}\nplatforms=linux-x86_64\n")
    assert project.run("make_release.sh", "1.2.0").returncode == 0
    manifest = json.loads((project.dist("1.2.0") / "omnia-manifest.json").read_text(encoding="utf-8"))
    assert [a["platform"] for a in manifest["assets"]] == ["linux-x86_64"]
    assert not (project.dist("1.2.0") / KIT_NAME).exists()


def test_same_commit_gives_the_same_packages(project):
    assert project.run("make_release.sh", "1.2.0").returncode == 0
    first = sha256(project.dist("1.2.0") / "omnia-1.2.0-linux-x86_64.zip")
    shutil.rmtree(project.root / "dist")
    assert project.run("make_release.sh", "1.2.0").returncode == 0
    assert sha256(project.dist("1.2.0") / "omnia-1.2.0-linux-x86_64.zip") == first


def test_beta_and_security_flags(project):
    project.write("backend/Cargo.toml", '[package]\nname = "omnia_backend_rust"\nversion = "1.3.0-beta.1"\n')
    project.write_notes("1.3.0-beta.1", NOTES)
    project.commit("chore: release 1.3.0-beta.1")
    assert refused(project.run("make_release.sh", "1.3.0-beta.1", "--channel", "stable"), "beta channel")
    result = project.run("make_release.sh", "1.3.0-beta.1", "--security")
    assert result.returncode == 0, result.stderr
    manifest = json.loads((project.dist("1.3.0-beta.1") / "omnia-manifest.json").read_text())
    assert manifest["channel"] == "beta" and manifest["security"] is True


@pytest.mark.parametrize("version", ["v1.2.0", "1.2", "1.2.0-", "1.2.0-beta_1", "1.2.0.0", ""])
def test_invalid_versions_are_refused(project, version):
    result = project.run("make_release.sh", version)
    assert result.returncode != 0
    assert not (project.root / "dist").exists()


def test_dirty_tree_is_refused(project):
    project.write("frontend/new.js", "x\n")
    assert refused(project.run("make_release.sh", "1.2.0"), "not clean")
    assert not (project.root / "dist").exists()


def test_cargo_version_mismatch_prints_the_fix(project):
    project.write_notes("1.2.1", NOTES)
    project.commit("chore: notes 1.2.1")
    result = project.run("make_release.sh", "1.2.1")
    assert refused(result, "says version 1.2.0, not 1.2.1")
    assert "sed -i 's/^version = \"1.2.0\"/version = \"1.2.1\"/' backend/Cargo.toml" in result.stderr


@pytest.mark.parametrize("notes, message", [
    ({k: v for k, v in NOTES.items() if k != "fr"}, "miss the languages: fr"),
    ({**NOTES, "en": "TODO-translate\nFixes"}, "TODO-translate"),
    ({**NOTES, "de": "  "}, "[de] are empty"),
    ({**NOTES, "pt": "Correções"}, "unknown keys: pt"),
    ({**NOTES, "it": "<b>Correzioni</b>"}, "contain HTML"),
    ({**NOTES, "es": "x" * 8001}, "longer than 8000"),
])
def test_bad_notes_are_refused(project, notes, message):
    project.write_notes("1.2.0", notes)
    project.commit("docs: notes")
    assert refused(project.run("make_release.sh", "1.2.0"), message)
    assert not (project.root / "dist").exists()


def test_missing_notes_are_refused(project):
    (project.root / "backend/tools/release/release-notes/1.2.0.json").unlink()
    project.commit("docs: drop notes")
    assert refused(project.run("make_release.sh", "1.2.0"), "release notes missing")


def test_key_readable_by_others_is_refused(project):
    project.key.chmod(0o644)
    assert refused(project.run("make_release.sh", "1.2.0"), "readable by group or others")
    project.key.chmod(0o640)
    assert refused(project.run("make_release.sh", "1.2.0"), "readable by group or others")


def test_key_that_is_not_the_embedded_one_is_refused(project, tmp_path):
    other = generate_key(tmp_path / "keys" / "other.pem")
    assert refused(project.run("make_release.sh", "1.2.0", OMNIA_RELEASE_KEY=str(other)),
                   "does not match RELEASE_PUBLIC_KEY_B64")


def test_missing_key_is_refused_and_default_path_is_under_home(project):
    env_without_key = project.env()
    del env_without_key["OMNIA_RELEASE_KEY"]
    result = sh(["bash", str(project.root / "backend/tools/release/make_release.sh"), "1.2.0"],
                cwd=project.root, env=env_without_key, check=False)
    assert refused(result, f"release key not found: {project.home}/.config/omnia-release/omnia-release-ed25519.pem")


# ---- protected key, reserve key, release_keys.sh (session 20a) ------------------------------------

PASSWORD = "correct horse battery staple"
KEYS_SCRIPT = REPO_ROOT / "backend" / "tools" / "release_keys.sh"


def test_unprotected_key_still_signs_with_a_warning(project):
    result = project.run("make_release.sh", "1.2.0")
    assert result.returncode == 0, result.stderr
    assert "is not password-protected" in result.stderr


def test_protected_key_signs_with_its_password(project, tmp_path):
    protected = protect_key(project.key, tmp_path / "keys" / "protected.pem", PASSWORD)
    assert protected.read_text().startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    result = project.run_with_password(PASSWORD, "make_release.sh", "1.2.0", OMNIA_RELEASE_KEY=str(protected))
    assert result.returncode == 0, result.stderr
    assert "not password-protected" not in result.stderr and PASSWORD not in result.stderr + result.stdout
    assert openssl_verify(project.key, project.dist("1.2.0") / "omnia-manifest.json")
    for path in project.dist("1.2.0").iterdir():
        assert PASSWORD.encode() not in path.read_bytes(), path


def test_protected_key_with_a_wrong_password_is_refused(project, tmp_path):
    protected = protect_key(project.key, tmp_path / "keys" / "protected.pem", PASSWORD)
    result = project.run_with_password("not the password", "make_release.sh", "1.2.0", OMNIA_RELEASE_KEY=str(protected))
    assert refused(result, "wrong password")
    assert not project.dist("1.2.0").exists()


def test_protected_key_signs_a_rules_release(project, tmp_path):
    protected = protect_key(project.key, tmp_path / "keys" / "protected.pem", PASSWORD)
    result = project.run_with_password(PASSWORD, "make_rules_release.sh", "2026.12",
                                       OMNIA_RELEASE_KEY=str(protected), OMNIA_PACK_RULES=stand_in_packer(project))
    assert result.returncode == 0, result.stderr
    out = project.dist("rules-2026.12")
    assert openssl_verify(project.key, out / "omnia-rules-manifest.json")
    assert openssl_verify(project.key, out / "omnia-rules-2026.12.bundle")


def test_protected_key_without_a_terminal_is_refused(project, tmp_path):
    protected = protect_key(project.key, tmp_path / "keys" / "protected.pem", PASSWORD)
    result = sh(["bash", str(project.root / "backend/tools/release/make_release.sh"), "1.2.0"], cwd=project.root,
                env=project.env(OMNIA_RELEASE_KEY=str(protected)), check=False,
                stdin=subprocess.DEVNULL, start_new_session=True)
    assert refused(result, "no terminal to ask the password on")


def test_reserve_key_signs_and_the_release_key_still_does(tmp_path):
    keys = tmp_path / "keys"
    keys.mkdir()
    release_key = generate_key(keys / "release.pem")
    reserve_key = generate_key(keys / "reserve.pem")
    project = Project(tmp_path / "repo", tmp_path / "home", reserve_key, public_b64(release_key),
                      reserve_public=public_b64(reserve_key))
    result = project.run("make_release.sh", "1.2.0")
    assert result.returncode == 0, result.stderr
    assert "RESERVE release key" in result.stderr
    assert openssl_verify(reserve_key, project.dist("1.2.0") / "omnia-manifest.json")
    assert project.run("publish_release.sh", "1.2.0").returncode == 0
    shutil.rmtree(project.dist("1.2.0"))
    result = project.run("make_release.sh", "1.2.0", OMNIA_RELEASE_KEY=str(release_key))
    assert result.returncode == 0, result.stderr
    assert "RESERVE" not in result.stderr
    stranger = generate_key(keys / "stranger.pem")
    shutil.rmtree(project.dist("1.2.0"))
    assert refused(project.run("make_release.sh", "1.2.0", OMNIA_RELEASE_KEY=str(stranger)),
                   "does not match RELEASE_PUBLIC_KEY_B64 or RELEASE_RESERVE_PUBLIC_KEY_B64")


def test_empty_reserve_slot_accepts_only_the_release_key(tmp_path):
    keys = tmp_path / "keys"
    keys.mkdir()
    release_key = generate_key(keys / "release.pem")
    project = Project(tmp_path / "repo", tmp_path / "home", release_key, public_b64(release_key), reserve_public="")
    assert project.run("make_release.sh", "1.2.0").returncode == 0
    other = generate_key(keys / "other.pem")
    shutil.rmtree(project.dist("1.2.0"))
    assert refused(project.run("make_release.sh", "1.2.0", OMNIA_RELEASE_KEY=str(other)), "does not match")


def run_keys_script(directory, home, *passwords, extra=()):
    env = {k: v for k, v in os.environ.items() if not k.startswith("OMNIA_")}
    env.update(HOME=str(home), OMNIA_RELEASE_PASS_STDIN="1")
    return sh(["bash", str(KEYS_SCRIPT), str(directory), *extra], env=env, check=False,
              input="".join(p + "\n" for p in passwords))


def test_release_keys_script_writes_a_protected_pair(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    keys = tmp_path / "usb" / "omnia-release"
    result = run_keys_script(keys, home, PASSWORD, PASSWORD)
    assert result.returncode == 0, result.stderr
    pem = keys / "omnia-release-reserve-ed25519.pem"
    pub_b64 = (keys / "omnia-release-reserve-ed25519.pub.b64").read_text()
    assert sorted(p.name for p in keys.iterdir()) == ["omnia-release-reserve-ed25519.pem",
                                                      "omnia-release-reserve-ed25519.pub.b64",
                                                      "omnia-release-reserve-ed25519.pub.pem"]
    assert pem.stat().st_mode & 0o777 == 0o600
    assert pem.read_text().startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert pub_b64.strip() in result.stdout and len(base64.b64decode(pub_b64)) == 32
    assert PASSWORD not in result.stdout + result.stderr
    # without the password openssl cannot open it; with it, it is the key of pub.b64
    assert sh(["openssl", "pkey", "-in", str(pem), "-passin", "stdin", "-noout"], check=False,
              input="wrong\n").returncode != 0
    der = subprocess.run(["openssl", "pkey", "-in", str(pem), "-passin", "stdin", "-pubout", "-outform", "DER"],
                         input=(PASSWORD + "\n").encode(), check=True, capture_output=True).stdout
    assert base64.b64encode(der[-32:]).decode() == pub_b64
    assert not list(home.iterdir()), "nothing is written under HOME"
    # nothing is overwritten
    assert refused(run_keys_script(keys, home, PASSWORD, PASSWORD), "already exists")
    assert pem.read_text().startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")


@pytest.mark.parametrize("passwords, message", [
    (("short", "short"), "at least 12 characters"),
    ((PASSWORD, PASSWORD + "x"), "the two passwords differ"),
    ((PASSWORD,), "no password on standard input"),
])
def test_release_keys_script_refuses_bad_passwords(tmp_path, passwords, message):
    keys = tmp_path / "keys"
    assert refused(run_keys_script(keys, tmp_path, *passwords), message)
    assert not keys.exists() or not list(keys.iterdir()), "nothing is left behind"


def test_release_keys_script_refuses_a_git_working_tree_and_odd_names(project, tmp_path):
    assert refused(run_keys_script(project.root / "keys", tmp_path, PASSWORD, PASSWORD), "inside a git working tree")
    assert not (project.root / "keys").exists()
    assert refused(run_keys_script(tmp_path / "keys", tmp_path, PASSWORD, PASSWORD, extra=("--name", "../x")),
                   "the name may hold")
    result = sh(["bash", str(KEYS_SCRIPT), str(tmp_path / "keys")], env={**os.environ, "HOME": str(tmp_path)},
                check=False, stdin=subprocess.DEVNULL, start_new_session=True)
    assert refused(result, "no terminal to ask the password on")


def test_generated_reserve_key_signs_a_release(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    keys = tmp_path / "keys"
    assert run_keys_script(keys, home, PASSWORD, PASSWORD).returncode == 0
    reserve_pem = keys / "omnia-release-reserve-ed25519.pem"
    reserve_public = (keys / "omnia-release-reserve-ed25519.pub.b64").read_text()
    release_key = generate_key(keys / "release.pem")
    project = Project(tmp_path / "repo", home, reserve_pem, public_b64(release_key), reserve_public=reserve_public)
    result = project.run_with_password(PASSWORD, "make_release.sh", "1.2.0")
    assert result.returncode == 0, result.stderr
    assert "RESERVE release key" in result.stderr
    manifest = project.dist("1.2.0") / "omnia-manifest.json"
    raw = base64.b64decode(Path(str(manifest) + ".sig").read_text())
    (tmp_path / "sig.bin").write_bytes(raw)
    verified = sh(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey",
                   str(keys / "omnia-release-reserve-ed25519.pub.pem"), "-in", str(manifest),
                   "-sigfile", str(tmp_path / "sig.bin")], check=False)
    assert verified.returncode == 0, verified.stderr


def test_existing_tag_and_existing_output_are_refused(project):
    (project.root / "dist" / "1.2.0").mkdir(parents=True)
    assert refused(project.run("make_release.sh", "1.2.0"), "already exists")
    assert (project.root / "dist" / "1.2.0").is_dir()  # an existing folder is never deleted
    project.git("tag", "v1.2.0")
    assert refused(project.run("make_release.sh", "1.2.0"), "tag v1.2.0 already exists")


def test_missing_binary_is_refused(project):
    (project.root / "backend/target/release/omnia_backend_rust").unlink()
    assert refused(project.run("make_release.sh", "1.2.0"), "no Linux binary")


# ---- offline bundles ---------------------------------------------------------------------------------

def bundle_entries(path):
    with tarfile.open(path) as tar:
        members = tar.getmembers()
        return [(m.name, m.isreg(), m.mode, m.uid, tar.extractfile(m).read()) for m in members]


def test_each_package_gets_an_offline_bundle(project):
    project.fake_binary("windows-x86_64")
    assert project.run("make_release.sh", "1.2.0").returncode == 0
    out = project.dist("1.2.0")
    for platform in ("linux-x86_64", "windows-x86_64"):
        bundle = out / f"omnia-update-1.2.0-{platform}.tar"
        assert bundle.read_bytes()[257:262] == b"ustar", "uncompressed ustar"
        names = ["omnia-manifest.json", "omnia-manifest.json.sig", f"omnia-1.2.0-{platform}.zip"]
        assert bundle_entries(bundle) == [(n, True, 0o644, 0, (out / n).read_bytes()) for n in names]
        assert f"{sha256(bundle)}  {bundle.name}" in (out / "SHA256SUMS").read_text()
    tools = project.root / "backend/tools/release"
    assert sh([sys.executable, str(tools / "offline_bundle.py"), "check", str(out)]).stdout.split() == [
        "omnia-update-1.2.0-linux-x86_64.tar", "omnia-update-1.2.0-windows-x86_64.tar"]
    # a second build never overwrites
    assert refused(sh([sys.executable, str(tools / "offline_bundle.py"), "build", str(out)], check=False), "already exists")


def test_offline_bundles_can_be_made_for_an_existing_release(project):
    assert project.run("make_release.sh", "1.2.0").returncode == 0
    out = project.dist("1.2.0")
    bundle = out / "omnia-update-1.2.0-linux-x86_64.tar"
    first = bundle.read_bytes()
    bundle.unlink()
    assert refused(project.run("publish_release.sh", "1.2.0"), "offline bundles")
    result = project.run("make_offline_bundles.sh", "1.2.0")
    assert result.returncode == 0, result.stderr
    assert bundle.read_bytes() == first, "the same release files give the same bundle"
    sh(["sha256sum", "--check", "--quiet", "SHA256SUMS"], cwd=out)
    assert "omnia-update-1.2.0-linux-x86_64.tar" in (out / "SHA256SUMS").read_text()
    assert refused(project.run("make_offline_bundles.sh", "1.2.0"), "already exists")
    assert refused(project.run("make_offline_bundles.sh", "9.9.9"), "not a finished app release")
    # never for a release whose signature does not verify
    bundle.unlink()
    manifest = out / "omnia-manifest.json"
    manifest.write_text(manifest.read_text().replace('"security": false', '"security": true'))
    assert refused(project.run("make_offline_bundles.sh", "1.2.0"), "does not verify")
    assert not bundle.exists()


def test_publish_refuses_a_bundle_that_differs_from_the_release(project):
    assert project.run("make_release.sh", "1.2.0").returncode == 0
    bundle = project.dist("1.2.0") / "omnia-update-1.2.0-linux-x86_64.tar"
    data = bytearray(bundle.read_bytes())
    data[1024] ^= 1  # inside the manifest bytes
    bundle.write_bytes(bytes(data))
    assert refused(project.run("publish_release.sh", "1.2.0"), "offline bundles")
    (project.dist("1.2.0") / "omnia-update-9.9.9-linux-x86_64.tar").write_bytes(b"x")
    bundle.unlink()
    assert refused(project.run("publish_release.sh", "1.2.0"), "offline bundles")
    assert not (project.home / "gh-called").exists()


# ---- publishing -------------------------------------------------------------------------------------

def test_publish_prints_the_command_and_runs_it_only_with_yes(project):
    assert project.run("make_release.sh", "1.2.0").returncode == 0
    result = project.run("publish_release.sh", "1.2.0")
    assert result.returncode == 0, result.stderr
    commit = project.git("rev-parse", "HEAD").strip()
    assert "gh release create v1.2.0 --repo terraSource1/Omnia-Network --target " + commit in result.stdout
    assert "omnia-manifest.json.sig" in result.stdout and "omnia-1.2.0-linux-x86_64.zip" in result.stdout
    assert "omnia-update-1.2.0-linux-x86_64.tar" in result.stdout
    assert "--prerelease" not in result.stdout
    assert "Nothing was published" in result.stdout
    assert not (project.home / "gh-called").exists()
    result = project.run("publish_release.sh", "1.2.0", "--yes", OMNIA_UPDATE_REPO="someone/omnia-fork")
    assert result.returncode == 0, result.stderr
    called = (project.home / "gh-called").read_text().splitlines()
    assert called[:6] == ["release", "create", "v1.2.0", "--repo", "someone/omnia-fork", "--target"]
    assert not any(KIT_NAME in arg for arg in called), "no Windows build, no kit"
    notes = (project.dist("1.2.0") / "github-notes.md").read_text()
    assert notes.startswith("Fixes") and "omnia-manifest.json.sig" in notes


def test_publish_uploads_the_windows_install_kit(project):
    project.fake_binary("windows-x86_64")
    assert project.run("make_release.sh", "1.2.0").returncode == 0
    assert project.run("publish_release.sh", "1.2.0", "--yes").returncode == 0
    called = (project.home / "gh-called").read_text().splitlines()
    assert str(project.dist("1.2.0") / KIT_NAME) in called


def test_publish_refuses_altered_releases(project):
    assert project.run("make_release.sh", "1.2.0").returncode == 0
    package = project.dist("1.2.0") / "omnia-1.2.0-linux-x86_64.zip"
    original = package.read_bytes()
    package.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    assert refused(project.run("publish_release.sh", "1.2.0"), "sha256 differs")
    package.write_bytes(original)
    manifest = project.dist("1.2.0") / "omnia-manifest.json"
    manifest.write_text(manifest.read_text().replace('"security": false', '"security": true'))
    assert refused(project.run("publish_release.sh", "1.2.0"), "does not verify")
    assert refused(project.run("publish_release.sh", "9.9.9"), "not a finished release")
    assert not (project.home / "gh-called").exists()


# ---- rules releases ---------------------------------------------------------------------------------

def stand_in_packer(project):
    path = project.home / "pack_rules_stand_in.py"
    path.write_text(STAND_IN_PACKER)
    return str(path)


def test_rules_release_is_signed_and_publishable(project):
    packer = stand_in_packer(project)
    result = project.run("make_rules_release.sh", "2026.12", OMNIA_PACK_RULES=packer)
    assert result.returncode == 0, result.stderr
    out = project.dist("rules-2026.12")
    manifest_path = out / "omnia-rules-manifest.json"
    bundle = out / "omnia-rules-2026.12.bundle"
    manifest = json.loads(manifest_path.read_text())
    assert manifest == {"schema": 1, "version": "2026.12", "published_at": manifest["published_at"],
                        "file": "omnia-rules-2026.12.bundle", "sha256": sha256(bundle),
                        "size": bundle.stat().st_size, "sources": ["omnia", "malpedia"]}
    assert openssl_verify(project.key, manifest_path) and openssl_verify(project.key, bundle)
    result = project.run("publish_release.sh", "rules-2026.12")
    assert result.returncode == 0, result.stderr
    assert "gh release create rules-2026.12" in result.stdout and "--latest=false" in result.stdout
    assert "omnia-rules-2026.12.bundle.sig" in result.stdout
    # the offline import file: exactly the signed bundle and its signature, plain USTAR
    offline = out / "omnia-rules-2026.12.tar"
    assert "omnia-rules-2026.12.tar" in result.stdout
    with tarfile.open(offline) as tar:
        members = tar.getmembers()
        assert [m.name for m in members] == ["omnia-rules-2026.12.bundle", "omnia-rules-2026.12.bundle.sig"]
        assert all(m.isreg() and m.mtime == 0 and m.uid == 0 and m.mode == 0o644 for m in members)
        assert tar.extractfile(members[0]).read() == bundle.read_bytes()
        assert tar.extractfile(members[1]).read() == (out / "omnia-rules-2026.12.bundle.sig").read_bytes()
    assert offline.read_bytes()[257:263] == b"ustar\x00"
    assert "omnia-rules-2026.12.tar" in (out / "SHA256SUMS").read_text()
    offline.unlink()
    assert refused(project.run("publish_release.sh", "rules-2026.12"), "offline import file")


def test_offline_tar_is_reproducible_and_refuses_odd_names(tmp_path):
    tool = TOOLS / "make_offline_tar.py"
    (tmp_path / "a.bundle").write_bytes(b"x" * 700)
    (tmp_path / "a.bundle.sig").write_text("sig")
    first, second = tmp_path / "1.tar", tmp_path / "2.tar"
    for out in (first, second):
        result = sh([sys.executable, "-I", str(tool), "--out", str(out), str(tmp_path / "a.bundle"), str(tmp_path / "a.bundle.sig")], check=False)
        assert result.returncode == 0, result.stderr
    assert first.read_bytes() == second.read_bytes()
    assert len(first.read_bytes()) % 10240 == 0
    (tmp_path / ".hidden").write_text("x")
    (tmp_path / "sp ace").write_text("x")
    for bad in (tmp_path / ".hidden", tmp_path / "sp ace", tmp_path / "missing", tmp_path):
        result = sh([sys.executable, "-I", str(tool), "--out", str(tmp_path / "bad.tar"), str(bad)], check=False)
        assert result.returncode == 1 and "refused" in result.stderr, bad
    assert not (tmp_path / "bad.tar").exists()


def test_rules_release_refusals(project, tmp_path):
    packer = stand_in_packer(project)
    assert refused(project.run("make_rules_release.sh", "2026.1", OMNIA_PACK_RULES=packer), "not a rules version")
    failing = tmp_path / "failing_packer.py"
    failing.write_text("import sys; sys.exit(3)\n")
    assert refused(project.run("make_rules_release.sh", "2026.12", OMNIA_PACK_RULES=str(failing)), "packer failed")
    wrong = tmp_path / "wrong_packer.py"
    wrong.write_text(STAND_IN_PACKER.replace('"version": a.version', '"version": "2026.11"'))
    assert refused(project.run("make_rules_release.sh", "2026.12", OMNIA_PACK_RULES=str(wrong)), "header version")
    assert refused(project.run("make_rules_release.sh", "2026.12", OMNIA_PACK_RULES=str(tmp_path / "none.py")),
                   "packer not found")
    assert not (project.root / "dist" / "rules-2026.12").exists()


# ---- release notes draft ----------------------------------------------------------------------------

def test_draft_notes_lists_commits_since_the_last_tag(project):
    project.git("tag", "v1.1.0")
    for message in ("feat: Hetzner reader", "fix(scan): wrong subnet", "chore: bump deps",
                    "fix(security): escape banner titles", "docs: guide", "feat!: new settings layout"):
        project.write("frontend/js/app.js", message)
        project.commit(message)
    result = sh([sys.executable, str(project.root / "backend/tools/release/draft_notes.py"), "1.2.0", "--force"],
                cwd=project.root, env=project.env(), check=False)
    assert result.returncode == 0, result.stderr
    notes = json.loads((project.root / "backend/tools/release/release-notes/1.2.0.json").read_text())
    assert list(notes) == ["it", "de", "en", "fr", "es"]
    assert len(set(notes.values())) == 1
    text = notes["en"]
    assert text.startswith("TODO-translate\n")
    assert "Security:\n- Escape banner titles" in text
    assert "Breaking changes:\n- New settings layout" in text
    assert "New:\n- Hetzner reader" in text and "Fixes:\n- Wrong subnet" in text
    assert "bump deps" not in text and "guide" not in text and "First" not in text
    result = sh([sys.executable, str(project.root / "backend/tools/release/draft_notes.py"), "1.2.0"],
                cwd=project.root, env=project.env(), check=False)
    assert result.returncode != 0 and "exists" in result.stderr
    project.commit("docs: draft notes")
    assert refused(project.run("make_release.sh", "1.2.0"), "TODO-translate")


# ---- shared constants and the committed fixtures ----------------------------------------------------

def test_payload_paths_come_from_manifest_rs():
    result = sh([sys.executable, str(TOOLS / "release_lib.py"), "payload-paths",
                 str(REPO_ROOT / "backend/src/updates/manifest.rs"), "omnia_backend_rust"])
    assert result.stdout.split() == ["omnia_backend_rust", "frontend/", "backend/rules/",
                                     "backend/tools/omnia_server_agent.py", "backend/deploy/config/guardrails"]


def test_committed_fixtures_verify_with_the_test_key(tmp_path):
    key = generate_key(tmp_path / "fixture.pem", FIXTURE_SEED)
    assert (FIXTURES / "test_public_key.b64").read_text().strip() == public_b64(key)
    for name in ("omnia-manifest.json", "omnia-rules-manifest.json", "omnia-rules-2026.12.bundle"):
        copy = tmp_path / name
        shutil.copy2(FIXTURES / name, copy)
        shutil.copy2(FIXTURES / (name + ".sig"), tmp_path / (name + ".sig"))
        assert openssl_verify(key, copy), name
    result = sh([sys.executable, str(TOOLS / "release_lib.py"), "check-assets", str(FIXTURES / "omnia-manifest.json")])
    assert result.stdout.split() == ["omnia-1.2.0-linux-x86_64.zip", "omnia-1.2.0-windows-x86_64.zip"]
    sh([sys.executable, str(TOOLS / "release_lib.py"), "check-assets", str(FIXTURES / "omnia-rules-manifest.json")])
    result = sh([sys.executable, str(TOOLS / "offline_bundle.py"), "check", str(FIXTURES)])
    assert result.stdout.split() == ["omnia-update-1.2.0-linux-x86_64.tar", "omnia-update-1.2.0-windows-x86_64.tar"]


def write_fixtures(scratch):
    """Rebuilds FIXTURES with the tool itself and the fixed TEST key (seed bytes 11)."""
    scratch = Path(scratch)
    key = generate_key(scratch / "fixture.pem", FIXTURE_SEED)
    project = Project(scratch / "repo", scratch / "home", key, public_b64(key))
    project.fake_binary("windows-x86_64")
    for script, args, env in (("make_release.sh", ["1.2.0"], {}),
                              ("make_rules_release.sh", ["2026.12"], {"OMNIA_PACK_RULES": stand_in_packer(project)})):
        result = project.run(script, *args, **env)
        if result.returncode != 0:
            raise SystemExit(result.stderr)
    FIXTURES.mkdir(parents=True, exist_ok=True)
    for folder in (project.dist("1.2.0"), project.dist("rules-2026.12")):
        for path in folder.iterdir():
            if path.name not in ("BUILD_INFO", "SHA256SUMS"):
                shutil.copy2(path, FIXTURES / path.name)
    (FIXTURES / "test_public_key.b64").write_text(public_b64(key) + "\n")


if __name__ == "__main__":
    if sys.argv[1:] != ["--write-fixtures"]:
        raise SystemExit("usage: python backend/tests/test_release_tools.py --write-fixtures")
    import tempfile
    with tempfile.TemporaryDirectory(prefix="omnia-release-fixtures-") as tmp:
        write_fixtures(tmp)
    print(f"fixtures written to {FIXTURES}")
