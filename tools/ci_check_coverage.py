"""Every check script must be called by some workflow, or it rots.

M8 already happened once: eight product checks were listed in the `paths`
filter ("re-include") but no step ever ran them, so they rotted silently
(check_memfd.py and check_supervisor.py crashed on import). This script is
the tripwire for the next one: it scans tools/check_*.py and
tools/check_*.js and fails if any of them is not actually invoked in
.github/workflows/main.yml or .github/workflows/launcher.yml.

A mention does not count as a call: the `paths` filters and comments name
these files all over both workflows. Only a real invocation counts --
`python3 tools/<name>.py` or `node tools/<name>.js` in a step's `run:`
block.

Exemptions (explicit, with reasons -- add to this table, do not silently
skip a file):
  check_supervisor.py   DEPRECATED, header says "do not run, do not wire
                        into CI": the supervisor it tested was removed in
                        the Dec-10 launcher rewrite. It fails loudly on
                        purpose if run.
  check_fresh_deploy.py Manual, header says "手动运行，不进 CI": it runs
                        against a live deployment by hand, not in CI.

Run: python3 tools/ci_check_coverage.py
"""
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOWS = [
    os.path.join(ROOT, ".github", "workflows", "main.yml"),
    os.path.join(ROOT, ".github", "workflows", "launcher.yml"),
]

# name -> why it is intentionally not called by any workflow.
EXEMPT = {
    "check_supervisor.py": "DEPRECATED (supervisor removed in the Dec-10 rewrite; header says do not run)",
    "check_fresh_deploy.py": "manual (header says 手动运行，不进 CI: runs against a live deployment by hand)",
}

CALL_RE = re.compile(r"(?:python3|node)\s+tools/(check_[A-Za-z0-9_]+\.(?:py|js))\b")


def main():
    called = set()
    for path in WORKFLOWS:
        with open(path, encoding="utf-8") as fh:
            called.update(CALL_RE.findall(fh.read()))

    missing = []
    for path in sorted(glob.glob(os.path.join(ROOT, "tools", "check_*.*"))):
        name = os.path.basename(path)
        if not (name.endswith(".py") or name.endswith(".js")):
            continue
        if name in EXEMPT:
            print("EXEMPT  %-32s %s" % (name, EXEMPT[name]))
            continue
        if name not in called:
            missing.append(name)
        else:
            print("CALLED  %s" % name)

    if missing:
        for name in missing:
            print("FAIL: %s is never invoked by any workflow step" % name)
        print("%d check script(s) are not called anywhere; wire one in or "
              "exempt it in tools/ci_check_coverage.py with a reason" % len(missing))
        return 1
    print("PASS: every check script is called by a workflow step")
    return 0


sys.exit(main())
