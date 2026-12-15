"""Every check script must be called by some workflow, or it rots.

M8 already happened once: eight product checks were listed in the `paths`
filter ("re-include") but no step ever ran them, so they rotted silently
(check_memfd.py and check_supervisor.py crashed on import). This script is
the tripwire for the next one: it scans tools/check_*.py and
tools/check_*.js and fails if any of them is not actually invoked in a
workflow step.

A mention does not count as a call (bug-hunt6 team 16): the `paths`
filters, YAML comments, shell comments, echo strings and heredoc bodies
name these files all over both workflows. Only a real invocation counts
-- `python3 tools/<name>.py` or `node tools/<name>.js` in a step's
`run:` block, outside comments/quotes/heredocs. All workflow files
under .github/workflows/ are enumerated, not just main/launcher.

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

# name -> why it is intentionally not called by any workflow.
EXEMPT = {
    "check_supervisor.py": "DEPRECATED (supervisor removed in the Dec-10 rewrite; header says do not run)",
    "check_fresh_deploy.py": "manual (header says 手动运行，不进 CI: runs against a live deployment by hand)",
}

CALL_RE = re.compile(
    r"(?:python3|node)\s+tools/(check_[A-Za-z0-9_]+\.(?:py|js))\b")


def _strip_shell_noise(run):
    """去掉 shell 注释、引号串与 heredoc 体，只留真命令面。

    echo "python3 tools/check_x.py"、# python3 tools/check_x.py、
    heredoc 里提一句都不是调用。行内注释只剥命令之后的 # 段
    （# 前须有空白，避免误剥 URL fragment 等）。
    """
    lines = run.splitlines()
    kept = []
    heredoc = None
    for line in lines:
        if heredoc is not None:
            if line.strip() == heredoc:
                heredoc = None
            continue
        match = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?",
                          line)
        if match:
            heredoc = match.group(1)
            line = line[:match.start()]
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        line = re.sub(r"\s+#.*$", "", line)
        line = re.sub(r"'[^'\n]*'|\"[^\"\n]*\"", "''", line)
        kept.append(line)
    return "\n".join(kept)


def called_in_run(run):
    """一个 run 块里真调用的 check 脚本名集合。"""
    return set(CALL_RE.findall(_strip_shell_noise(run or "")))


def workflow_files(root=ROOT):
    directory = os.path.join(root, ".github", "workflows")
    try:
        names = os.listdir(directory)
    except OSError:
        return []
    return [os.path.join(directory, name) for name in sorted(names)
            if name.endswith((".yml", ".yaml"))]


def called_scripts(root=ROOT):
    """全部 workflow 的 step run 块里真调用的 check 脚本。"""
    import yaml
    called = set()
    for path in workflow_files(root):
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
        jobs = doc.get("jobs") or {}
        if not isinstance(jobs, dict):
            continue
        for job in jobs.values():
            if not isinstance(job, dict):
                continue
            for step in job.get("steps") or []:
                if isinstance(step, dict):
                    called.update(called_in_run(step.get("run")))
    return called


def main():
    called = called_scripts()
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
              "exempt it in tools/ci_check_coverage.py with a reason"
              % len(missing))
        return 1
    print("PASS: every check script is called by a workflow step")
    return 0


if __name__ == "__main__":
    sys.exit(main())
