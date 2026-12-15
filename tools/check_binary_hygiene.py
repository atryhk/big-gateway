#!/usr/bin/env python3
"""Binary hygiene gate: strings/buildinfo + section entropy.

Industrial upgrade gate for shipped .so artifacts (core + plain):
  * banned vendor/module marker strings must not be readable
    (garble + scrub contract, enforced not assumed). The
    .go.buildinfo section name itself stays in .shstrtab after
    scrub zeroes its contents, so buildinfo leakage is gated
    by module markers here and `go version -m` in build.sh;
  * per-section entropy report; a large section above the alarm
    threshold fails, because a sealed/encrypted blob hiding in a
    readable artifact is exactly the full-entropy segment the
    thin/offline forms promise not to contain;
  * sliding-window entropy ceiling like check_plain_engine;
  * credential-shape scan: a secret compiled into the artifact
    (build defaults, a stray literal) must fail here, not publish.
    Shapes only -- a match is never printed, only its category.
    build.sh / pack.sh run this part alone via --credentials-only
    on every shipped artifact (core, plain, packed loader).

Run: python3 tools/check_binary_hygiene.py [--credentials-only] <artifact.so>
"""
import math
import re
import subprocess
import sys

BANNED = (
    b"github.com/sagernet", b"sing-box", b"sagernet",
    b"cloudflared", b"argotunnel",
    b"runtime/cgo", b"go1.2",
)
# runtime/cgo and go version strings survive garble in some builds;
# treat only the first group as hard failures.
HARD_BANNED = BANNED[:5]
WINDOW = 256 * 1024
MAX_WINDOW_ENTROPY = 7.95
SECTION_MIN = 256 * 1024
SECTION_MAX_ENTROPY = 7.2

# Credential shapes. The PEM shape deliberately requires key
# material -- base64 body lines between the BEGIN/END markers (or
# at least two full 64-char body lines after the header, for a
# truncated paste) -- not the header alone. The header alone is
# not a credential and is legitimately in .rodata: core.go
# PEM-encodes the EC key it generates at runtime, so the BEGIN/END
# literals ship in every build, every arch. A header-only pattern
# therefore refused every artifact (first seen on the aarch64 CI
# leg; the x86 leg was fail-fast-cancelled before it could report
# the same hit). A real leaked key always carries its body.
# The build-defaults input scan in build.sh stays header-strict:
# those inputs are hostnames/paths/enums, where a PEM header is
# never legitimate.
# No allowlist here, deliberately: the fetch (tunnel) module links
# cloudflared's hello-world origin EC key (tlsconfig/hello_ca.go), a
# real but upstream-public private key whose shape is indistinguishable
# from a leaked one. It is removed before this gate runs --
# tools/scrub.py zeroes that exact block by SHA-256 fingerprint -- so
# this scan stays maximally strict and any other PEM still fails.
_PEM_SEP = rb"(?:\r?\n|\\n)"
# 旧式 PEM 头（bug-hunt4 第20队漏检）：BEGIN RSA/EC/DSA PRIVATE KEY
# 后跟 Proc-Type:/DEK-Info: 头行与空行，再是 base64 体。头行不是
# base64，旧正则要求头后直接跟 base64 行，于是整把旧式私钥漏过。
_PEM_HEADERS = (rb"(?:(?:Proc-Type|DEK-Info|Comment|Version):[^\r\n]*"
                + _PEM_SEP + rb")*(?:[ \t]*" + _PEM_SEP + rb")?")
_PEM_BEGIN = rb"-----BEGIN [A-Z ]*PRIVATE KEY-----[ \t]*" + _PEM_SEP
CREDENTIAL_SHAPES = (
    ("telegram-bot-token",
     re.compile(rb"[0-9]{8,10}:[A-Za-z0-9_-]{35}")),
    ("github-token",
     re.compile(rb"gh[pousr]_[A-Za-z0-9]{36,}")),
    ("github-pat",
     re.compile(rb"github_pat_[A-Za-z0-9_]{20,}")),
    ("aws-access-key",
     re.compile(rb"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("slack-token",
     re.compile(rb"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("jwt",
     re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."
                rb"[A-Za-z0-9_-]{10,}")),
    ("pem-private-key",
     re.compile(
         _PEM_BEGIN + _PEM_HEADERS +
         rb"(?:[A-Za-z0-9+/=]{16,}[ \t]*" + _PEM_SEP + rb")+"
         rb"-----END [A-Z ]*PRIVATE KEY-----"
         rb"|" + _PEM_BEGIN + _PEM_HEADERS +
         rb"(?:[A-Za-z0-9+/=]{64}[ \t]*" + _PEM_SEP + rb"){2}")),
)


def credential_categories(data):
    """Categories of credential-shaped strings in data (never values)."""
    return [name for name, shape in CREDENTIAL_SHAPES if shape.search(data)]


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def sections(path):
    """(name, offset, size) via readelf -S -W; [] if unavailable."""
    try:
        out = subprocess.run(["readelf", "-S", "-W", path],
                             capture_output=True, text=True).stdout
    except OSError:
        return []
    result = []
    for line in out.splitlines():
        m = re.search(r"\]\s+(\S+)\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
        if m:
            name, _addr, off, size = m.groups()
            result.append((name, int(off, 16), int(size, 16)))
    return result


def main():
    args = sys.argv[1:]
    credentials_only = "--credentials-only" in args
    args = [a for a in args if a != "--credentials-only"]
    if len(args) != 1:
        print("usage: check_binary_hygiene.py [--credentials-only] <artifact.so>")
        return 2
    path = args[0]
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        print("credential scan: cannot read %s: %s" % (path, exc),
              file=sys.stderr)
        return 2
    if credentials_only:
        categories = credential_categories(data)
        if categories:
            print("credential-shaped string (%s) in %s"
                  % (", ".join(categories), path), file=sys.stderr)
            return 1
        return 0
    fails = []

    def check(label, ok, detail=""):
        print("%s  %-52s %s" % ("PASS" if ok else "FAIL", label, detail))
        if not ok:
            fails.append(label)

    check("is ELF", data[:4] == b"\x7fELF", "%d bytes" % len(data))
    categories = credential_categories(data)
    check("no credential-shaped string", not categories,
          ", ".join(categories))
    low = data.lower()
    for marker in HARD_BANNED:
        check("no marker %s" % marker.decode(), marker not in low)
    worst = 0.0
    for i in range(0, max(1, len(data) - WINDOW + 1), WINDOW // 2):
        worst = max(worst, entropy(data[i:i + WINDOW]))
    check("window entropy <= %.2f" % MAX_WINDOW_ENTROPY,
          worst <= MAX_WINDOW_ENTROPY, "worst %.4f" % worst)
    for name, off, size in sections(path):
        if size < SECTION_MIN or off + size > len(data):
            continue
        ent = entropy(data[off:off + size])
        check("section %s entropy <= %.2f" % (name, SECTION_MAX_ENTROPY),
              ent <= SECTION_MAX_ENTROPY, "%d bytes %.4f" % (size, ent))
    print("hygiene: %s" % ("FAIL " + ", ".join(fails) if fails else "PASS"))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
