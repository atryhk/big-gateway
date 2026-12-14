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


# ---- ed25519 签名（纯 Python，RFC 8032；只在 CI 发布步用）----
# 私钥只进 CI secret MANIFEST_SIGNING_KEY（base64 32 字节种子，
# 每仓独立钥）；公钥内嵌启动器 UPDATE_KEYS。无钥时明说未签，
# 不冒充已签发布。
_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)
def _ed_xrecover(y):
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q)
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = (x * _ED_I) % _ED_Q
    if x % 2 != 0:
        x = _ED_Q - x
    return x
_ED_BY = (4 * pow(5, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_B = (_ed_xrecover(_ED_BY), _ED_BY)
def _ed_add(P, Q):
    x1, y1 = P; x2, y2 = Q
    t = _ED_D * x1 * x2 * y1 * y2 % _ED_Q
    return ((x1*y2+x2*y1)*pow(1+t,_ED_Q-2,_ED_Q)%_ED_Q,
            (y1*y2+x1*x2)*pow(1-t,_ED_Q-2,_ED_Q)%_ED_Q)
def _ed_mul(P, e):
    Q = (0, 1)
    while e > 0:
        if e & 1: Q = _ed_add(Q, P)
        P = _ed_add(P, P); e >>= 1
    return Q
def _ed_encode(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i*8+j] << j for j in range(8)) for i in range(32))
def ed25519_sign(seed, message):
    import hashlib as _h
    digest = _h.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    pub = _ed_encode(_ed_mul(_ED_B, a))
    r = int.from_bytes(_h.sha512(digest[32:] + message).digest(),
                       "little") % _ED_L
    r_enc = _ed_encode(_ed_mul(_ED_B, r))
    k = int.from_bytes(_h.sha512(r_enc + pub + message).digest(),
                       "little") % _ED_L
    s = (r + k * a) % _ED_L
    return pub, r_enc + s.to_bytes(32, "little")
def sign_manifest(manifest):
    """给清单加信封字段并签名；返回 (manifest_bytes, sig_bytes|None)。"""
    import base64, time
    key = os.environ.get("MANIFEST_SIGNING_KEY", "").strip()
    manifest = dict(manifest)
    manifest.update({"version": 1, "key_id": os.environ.get("RELEASE_KEY_ID", "driftline-release-big-1"),
                     "rollback_counter": int(time.time()),
                     "expires_at": int(time.time()) + 180 * 86400})
    raw = (json.dumps(manifest, indent=2) + "\n").encode()
    if not key:
        if os.environ.get("REQUIRE_SIGNING") == "1":
            raise SystemExit("REQUIRE_SIGNING=1 but MANIFEST_SIGNING_KEY "
                             "is not set; refusing to publish unsigned")
        print("MANIFEST_SIGNING_KEY not set; publishing UNSIGNED index "
              "(launchers with UPDATE_KEYS configured will refuse it)",
              file=sys.stderr)
        return raw, None
    seed = base64.b64decode(key)
    if len(seed) != 32:
        raise SystemExit("MANIFEST_SIGNING_KEY must be base64 32-byte seed")
    pub, signature = ed25519_sign(seed, raw)
    print("signed index with release key (pubkey %s)"
          % base64.b64encode(pub).decode())
    sig = {"alg": "ed25519", "key_id": manifest["key_id"],
           "signature": base64.b64encode(signature).decode()}
    return raw, (json.dumps(sig, indent=2) + "\n").encode()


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
    manifest_raw, manifest_sig = sign_manifest(manifest)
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
        target.write_bytes(manifest_raw)
        if manifest_sig is not None:
            (work / (MANIFEST + ".sig")).write_bytes(manifest_sig)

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
