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

Execution semantics count too (bug-hunt7 teams 14/16): a call that
cannot fail the step is not a gate. `check || true`, `! check`,
`check &`, `check | tee`, condition position (`if check; then`),
dead code (`exit 0` before it, `if false; then ... fi`),
`set +e` regions, unquoted `echo python3 tools/check_x.py`,
step/job `if: false`, `continue-on-error: true`, and orphan jobs
outside the publish needs closure all do NOT count. Conversely
`python3 ./tools/check_x.py`, `python3 -u tools/check_x.py` and
`cd tools && python3 check_x.py` are real calls and count.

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

# A call at command position: start of a segment, optionally after
# `cd tools &&` (then the bare check_ name) -- handled by rewriting
# that segment prefix before matching. Interpreter flags (-u etc.)
# and ./ prefix are real calls.
CALL_RE = re.compile(
    r"^(?:python3|node)(?:\s+-[A-Za-z]+)*\s+(?:\./)?tools/"
    r"(check_[A-Za-z0-9_]+\.(?:py|js))\b")
BARE_CALL_RE = re.compile(
    r"^(?:python3|node)(?:\s+-[A-Za-z]+)*\s+"
    r"(check_[A-Za-z0-9_]+\.(?:py|js))\b")
# Segment separators, keeping the operator: && || ; | & (but not
# the & of && or a trailing redirect like 2>&1 -- those lines keep
# the call at segment start and the redirect in its arguments).
SEGMENT_RE = re.compile(r"(&&|\|\||;|\||(?<!&)&(?!&))")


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


def _segments(line):
    """[(preceding_operator_or_None, segment_text)] for one line."""
    parts = SEGMENT_RE.split(line)
    segments = [(None, parts[0])]
    for i in range(1, len(parts) - 1, 2):
        segments.append((parts[i], parts[i + 1]))
    return segments


def called_in_run(run):
    """一个 run 块里真会执行且失败会红的 check 脚本名集合。"""
    called = set()
    dead = False        # unconditional exit seen at top level
    set_e = True        # GitHub runs bash -e by default
    # Block stack entries: True = dead branch (if false), False =
    # live/conditional branch. Calls in a conditional branch still
    # block when they run; only provably-dead branches do not.
    blocks = []
    for raw_line in _strip_shell_noise(run or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line == "fi" or line.startswith("fi ") or line == "done":
            if blocks:
                blocks.pop()
            continue
        if re.match(r"^(else|elif)\b", line):
            if blocks:
                # else of `if false` is live; else of a live if is
                # conditional-live. Either way not provably dead.
                blocks[-1] = False
            continue
        # Track if/for/while blocks opening on this line.
        opens = None
        if re.match(r"^if\s+(false|:|0)\b", line):
            opens = True
        elif re.match(r"^(if|for|while|until)\b", line):
            opens = False
        if opens is True and re.search(r"\b(then|do)\b", line):
            # if false; then check; fi (same line) or the block
            # form with the body on following lines.
            if not re.search(r"\b(fi|done)\b", line):
                blocks.append(True)
            continue
        if dead or any(blocks):
            if opens is not None and not re.search(r"\bfi\b", line):
                blocks.append(opens)
            continue
        if re.match(r"^set\s+\+e\b", line) or "set +e" in line.split(";")[0]:
            set_e = False
        if re.match(r"^set\s+-[A-Za-z]*e", line):
            set_e = True
        segments = _segments(line)
        for idx, (operator, segment) in enumerate(segments):
            text = segment.strip()
            # `then`/`do` prefixes: the command after them is at
            # command position (the if-condition segment itself
            # starts with `if`, so condition calls never match).
            text = re.sub(r"^(then|do)\s+", "", text)
            if re.match(r"^exit\b", text) and operator in (None, ";", "&&") \
                    and not blocks:
                dead = True
                break
            if not set_e:
                continue
            # `|| cmd` runs only on failure of the previous command;
            # a check there does not gate the normal path.
            if operator == "||":
                continue
            match = CALL_RE.match(text)
            if not match and idx > 0:
                # cd tools && python3 check_x.py
                prev = segments[idx - 1][1].strip()
                if operator == "&&" and re.fullmatch(
                        r"cd\s+(?:\./)?tools", prev):
                    match = BARE_CALL_RE.match(text)
            if not match:
                continue
            # What follows the call decides whether its failure
            # still fails the step: `|| true`/`|| echo` swallow it,
            # `&` backgrounds it, `|` makes the pipe status the
            # last command's. `&&`/`;`/end-of-line keep it gating
            # under bash -e.
            if idx + 1 < len(segments):
                next_operator, next_text = segments[idx + 1]
                if next_operator in ("&", "|"):
                    continue
                if next_operator == "||" and re.match(
                        r"^(true|:|echo\b|exit\s+0\b)",
                        next_text.strip()):
                    continue
                if next_operator == "||":
                    # check || handler: failure is handled, the
                    # handler decides; not a plain gate.
                    continue
            called.add(match.group(1))
        if opens is not None and not re.search(r"\bfi\b|\bdone\b", line):
            blocks.append(opens)
    return called


def _step_disabled(node):
    """step/job 永不执行或失败不红：if: false / continue-on-error。"""
    if not isinstance(node, dict):
        return True
    cond = node.get("if")
    if cond is False or (isinstance(cond, str) and cond.strip() in
                         ("false", "${{ false }}", "${{false}}")):
        return True
    coe = node.get("continue-on-error")
    if coe is True or (isinstance(coe, str)
                       and coe.strip().lower() == "true"):
        return True
    return False


def workflow_files(root=ROOT):
    directory = os.path.join(root, ".github", "workflows")
    try:
        names = os.listdir(directory)
    except OSError:
        return []
    return [os.path.join(directory, name) for name in sorted(names)
            if name.endswith((".yml", ".yaml"))]


def _publish_closure(jobs):
    """发布 job + 其 needs 闭包；无发布 job 的 workflow 里任何
    job 红了都不拦发布，调用一律不计数（孤儿 job 假绿）。"""
    publish = [name for name in jobs
               if name in ("release", "publish")]
    if not publish:
        return set()
    seen, stack = set(publish), list(publish)
    while stack:
        job = jobs.get(stack.pop()) or {}
        needs = job.get("needs") or []
        if isinstance(needs, str):
            needs = [needs]
        for need in needs:
            if need not in seen:
                seen.add(need)
                stack.append(need)
    return seen


def called_scripts(root=ROOT):
    """全部 workflow 发布闭包内真调用的 check 脚本。"""
    import yaml
    called = set()
    for path in workflow_files(root):
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
        jobs = doc.get("jobs") or {}
        if not isinstance(jobs, dict):
            continue
        closure = _publish_closure(jobs)
        for job_name, job in jobs.items():
            if job_name not in closure or not isinstance(job, dict):
                continue
            if _step_disabled(job):
                continue
            for step in job.get("steps") or []:
                if isinstance(step, dict) \
                        and not _step_disabled(step):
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
