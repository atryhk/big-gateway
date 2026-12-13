#!/usr/bin/env python3
"""Publish the sealed and thin artifacts to the pack repository.

This is the step that used to be done by hand: download each file from the
release, `git clone` the pack repo, copy them in, update the digests, commit,
push. Four commands and two chances to forget one.

What it does instead:

  1. clones the pack repository into a temporary directory;
  2. copies the four files in, leaving the names alone;
  3. rewrites assets.json so each digest matches the file on disk;
  4. commits and pushes, unless nothing changed.

The commit is skipped when the digests already match. A release that produced an
identical build -- a workflow re-run, a revert of a revert -- should not create a
commit in the pack repository that changes nothing but the timestamp.

Authentication is a token in EDGE_TOKEN. It needs write access to the pack
repository only, which is the reason the two are separate repositories in the
first place: the build project does not get to push to itself, and this runs in
the build project's CI with a token scoped to one repository.

    python3 tools/publish_pack.py --src artifacts
    python3 tools/publish_pack.py --src artifacts --dry-run
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FILES = (
    ("cache-x86.bin", "loader", False),
    ("cache-arm.bin", "loader", False),
    ("fetch-x86.bin", "module", True),
    ("fetch-arm.bin", "module", True),
    # The container key, sealed. It ships beside the artifacts so a deployment
    # only has to upload the launcher: the key arrives with the modules it
    # opens, and a `cat` on it shows a base64 blob.
    ("default.c7", "config", False),
    # Thin deployments: the engine plugin (plain loader .so, loaded
    # from disk), the clean engine it swaps itself for, and the net
    # connector the core maps from a memfd. assets.json carries a
    # sha256 for every entry, thin launchers verify before loading.
    ("engine-x86.so", "engine", False),
    ("engine-arm.so", "engine", False),
    ("clean-x86.so", "engine", True),
    ("clean-arm.so", "engine", True),
    ("net-x86.so", "module", True),
    ("net-arm.so", "module", True),
    # Offline deployments: the plain engine .so, loaded from disk
    # beside the offline launcher. No update channel reads it; it
    # is published so an operator can fetch the matching build.
    ("plain-x86.so", "engine", True),
    ("plain-arm.so", "engine", True),
)

DEFAULT_REPO = "atryhk/edge-kit-xl"
DEFAULT_BRANCH = "main"
# Where the files live inside the pack repository.
LIB_DIR = "pykit/assets/lib"
MANIFEST = "pykit/assets/assets.json"
# The URL a launcher builds: it never learns where the bytes came from.
RAW_BASE = "https://raw.githubusercontent.com/{repo}/{branch}/" + LIB_DIR


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(args: list[str], cwd: Path | None = None, quiet: bool = True) -> str:
    proc = subprocess.run(
        args, cwd=cwd, check=False, capture_output=True, text=True)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError("%s failed: %s" % (" ".join(args), detail))
    return proc.stdout if quiet else proc.stdout + proc.stderr


def clone(repo: str, branch: str, token: str, dest: Path) -> None:
    url = "https://x-access-token:%s@github.com/%s.git" % (token, repo)
    run(["git", "clone", "--depth", "1", "--branch", branch, url, str(dest)])


def build_manifest(src: Path, repo: str, branch: str) -> dict:
    base = RAW_BASE.format(repo=repo, branch=branch)
    assets = []
    for name, kind, optional in FILES:
        path = src / name
        if not path.is_file():
            raise SystemExit("missing %s in %s" % (name, src))
        assets.append({
            "name": name,
            "url": base + "/" + name,
            "sha256": sha256_of(path),
            "kind": kind,
            "optional": optional,
        })
    return {"assets": assets}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="artifacts",
                    help="directory holding the four sealed files")
    ap.add_argument("--repo", default=DEFAULT_REPO)
    ap.add_argument("--branch", default=DEFAULT_BRANCH)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    src = Path(args.src).resolve()
    token = os.environ.get("EDGE_TOKEN", "").strip()
    if not token and not args.dry_run:
        # Exit 2, not 0: a missing credential is a misconfiguration, and a
        # silent success here used to let CI go green while the pack kept
        # serving the previous build. --dry-run still succeeds without a
        # token: it only builds the manifest and never pushes.
        print("EDGE_TOKEN is not set; refusing to publish the pack "
              "(exit 2: missing credential, not a successful no-op)",
              file=sys.stderr)
        return 2

    manifest = build_manifest(src, args.repo, args.branch)
    for a in manifest["assets"]:
        print("  %-16s %s" % (a["name"], a["sha256"][:16]))

    if args.dry_run:
        print(json.dumps(manifest, indent=1))
        return 0

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "pack"
        clone(args.repo, args.branch, token, work)

        lib = work / LIB_DIR
        lib.mkdir(parents=True, exist_ok=True)
        for name, _, _ in FILES:
            shutil.copy2(src / name, lib / name)

        target = work / MANIFEST
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

        # Nothing to say if the tree already matches. A re-run of the same build
        # should not add a commit that only moves a timestamp.
        status = run(["git", "status", "--porcelain"], cwd=work)
        if not status.strip():
            print("pack repository already up to date")
            return 0

        run(["git", "config", "user.name", "runtime-ci"], cwd=work)
        run(["git", "config", "user.email", "runtime-ci@users.noreply.github.com"],
            cwd=work)
        run(["git", "add", "-A"], cwd=work)
        message = "Update pack to %s\n\nDigests refreshed from the build that just published:\n%s" % (
            os.environ.get("GITHUB_SHA", "a new build")[:12],
            "\n".join("  %-16s %s" % (a["name"], a["sha256"][:16])
                      for a in manifest["assets"]))
        run(["git", "commit", "-m", message], cwd=work)
        run(["git", "push", "origin", args.branch], cwd=work)
        print("pushed to %s@%s" % (args.repo, args.branch))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
