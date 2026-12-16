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

Execution semantics count too (bug-hunt7/8 teams 14/16): a call that
cannot fail the step is not a gate. `check || true`, `! check`,
`check &`, `check | tee`, condition position (`if check; then`),
dead code (`exit 0`/`exec true` before it, `if false`/`while false`/
`if ! true` branches, `if true; then exit 0; fi` before it),
`set +e`/`set +o errexit`/`eval 'set +e'` regions, function bodies
that are never called, interpreter shadowing
(`python3() { return 0; }`), `trap 'exit 0' ERR`, line-continuation
swallowing (`check \\` + `|| true`), chained swallowing
(`check && true || true`, and `check && true` with more script after
it -- bash -e does not exit for a non-final && list member, verified
locally), unquoted `echo python3 tools/check_x.py`, step/job `if:`
that is not provably true (a conditional gate step may be skipped on
the push path), `continue-on-error` in any truthy spelling, publish
jobs whose `if: always()` runs despite a red gate, and orphan jobs
outside the publish needs closure all do NOT count. Conversely
`python3 ./tools/check_x.py`, `python3 -u tools/check_x.py` and
`cd tools && python3 check_x.py` are real calls and count, as does a
`check && next` chain that is the script's last statement (its
failure is the script's exit status).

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
# and ./ prefix are real calls. The generic form also matches
# non-check tools (shadow_ledger.py, ci_check_coverage.py) so the
# topology gate can reuse the exact same execution semantics.
CALL_RE = re.compile(
    r"^(?:python3|node)(?:\s+-[A-Za-z]+)*\s+(?:\./)?tools/"
    r"([A-Za-z0-9_]+\.(?:py|js))\b")
BARE_CALL_RE = re.compile(
    r"^(?:python3|node)(?:\s+-[A-Za-z]+)*\s+"
    r"([A-Za-z0-9_]+\.(?:py|js))\b")
# Segment separators, keeping the operator: && || ; | & (but not
# the & of && or a trailing redirect like 2>&1 -- those lines keep
# the call at segment start and the redirect in its arguments).
SEGMENT_RE = re.compile(r"(&&|\|\||;|\||(?<!&)&(?!&))")
# Provably-false / provably-true shell conditions.
FALSE_COND = r"(?:false|:|0|!\s*(?:true|:)|test\s+false|\[\s*false\s*\])"
TRUE_COND = r"(?:true|:|!\s*(?:false|:)|test\s+true|\[\s*true\s*\])"
FUNC_DEF_RE = re.compile(
    r"^(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{"
    r"|^function\s+([A-Za-z_][A-Za-z0-9_]*)\b")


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


def _norm_expr(cond):
    """归一 if/coe 表达式：去 ${{ }}、空白、引号大小写。"""
    if cond is True:
        return "true"
    if cond is False:
        return "false"
    text = str(cond or "").strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2]
    text = text.replace('"', "'")
    return re.sub(r"\s+", "", text).lower()


def _step_disabled(node):
    """step/job 永不执行或失败不红：if 恒假 / coe 恒真（归一后）。

    hunt8 第16队：`${{  false  }}`、`False`、`0`、`${{ !true }}`、
    `continue-on-error: ${{ true }}` 旧版全不识。
    """
    if not isinstance(node, dict):
        return True
    if _norm_expr(node.get("if")) in (
            "false", "0", "!true", "nottrue", "!(true)"):
        return True
    if _norm_expr(node.get("continue-on-error")) in (
            "true", "1", "!false"):
        return True
    return False


def _step_gating(node, job=None):
    """step/job 的调用是否真拦发布：无 if 或 if 恒真、无 coe。

    条件 if（event_name/inputs/vars/matrix…）在 push 发布路径上
    可能跳过，调用不计数（hunt8 第14队 P2-1）；coe 表达式形
    同样不计数。job 级同理：条件 job 被跳过时 needs 它的
    publish 也跳过（fail-closed），但其内调用不能冒充门禁。
    """
    if not isinstance(node, dict):
        return False
    cond = node.get("if")
    if cond is not None and _norm_expr(cond) not in ("true", "1"):
        # matrix 维度条件：矩阵里有满足的腿时该步真跑且
        # needs 全腿通过才发布，算门禁（合影 full 变体步）。
        match = re.fullmatch(
            r"matrix\.([A-Za-z0-9_]+)=='([^']+)'",
            _norm_expr(cond))
        if not match or not isinstance(job, dict):
            return False
        matrix = ((job.get("strategy") or {}).get("matrix")
                  or {})
        values = [str(v) for v in matrix.get(match.group(1))
                  or []]
        for entry in matrix.get("include") or []:
            if isinstance(entry, dict) \
                    and entry.get(match.group(1)) is not None:
                values.append(str(entry[match.group(1)]))
        if match.group(2) not in values:
            return False
    coe = node.get("continue-on-error")
    if coe is not None and _norm_expr(coe) not in ("false", "0"):
        return False
    return True


def gating_calls_in_run(run):
    """一个 run 块里真会执行且失败会红的 tools 脚本名集合。"""
    called = set()
    # 行续接先拼：check \ 换行 || true 是同一命令（hunt8 P2-2）。
    text = re.sub(r"\\\n[ \t]*", " ", _strip_shell_noise(run or ""))
    lines = [line.strip() for line in text.splitlines()]
    lines = [line for line in lines if line]
    dead = False        # unconditional exit/exec seen at top level
    set_e = True        # GitHub runs bash -e by default
    poisoned = False    # eval/trap/interpreter-shadow seen
    # Block stack: dict(dead=provably-dead branch,
    # true_branch=if-true body, exit_seen=exit/exec inside).
    blocks = []
    func_depth = 0      # inside a function definition body
    for pos, line in enumerate(lines):
        last = pos == len(lines) - 1
        if func_depth:
            func_depth += line.count("{") - line.count("}")
            if func_depth <= 0:
                func_depth = 0
                # `}` 后同行还有命令时继续解析余部。
                rest = line.rsplit("}", 1)[-1].strip(" ;")
                if not rest:
                    continue
                line = rest
            else:
                continue
        if line == "fi" or line.startswith("fi ") or line == "done" \
                or line.startswith("done "):
            if blocks:
                block = blocks.pop()
                if block["true_branch"] and block["exit_seen"]:
                    dead = True
            continue
        if re.match(r"^(else|elif)\b", line):
            if blocks:
                # else of a dead branch is live; else of a true
                # branch is dead; else of conditional is live.
                was = blocks[-1]
                blocks[-1] = {
                    "dead": was["true_branch"],
                    "true_branch": False, "exit_seen": False}
            continue
        # Function definition: body calls are not executions.
        func = FUNC_DEF_RE.match(line)
        if func:
            name = func.group(1) or func.group(2)
            if name in ("python3", "node"):
                poisoned = True
            depth = line.count("{") - line.count("}")
            if depth > 0:
                func_depth = depth
            continue
        # Track if/for/while/until blocks opening on this line.
        opens = None
        if re.match(r"^(?:if|while)\s+" + FALSE_COND + r"\b", line) \
                or re.match(r"^until\s+" + TRUE_COND + r"\b", line):
            opens = {"dead": True, "true_branch": False,
                     "exit_seen": False}
        elif re.match(r"^if\s+" + TRUE_COND + r"\b", line):
            opens = {"dead": False, "true_branch": True,
                     "exit_seen": False}
        elif re.match(r"^(if|for|while|until)\b", line):
            opens = {"dead": False, "true_branch": False,
                     "exit_seen": False}
        in_dead = dead or any(b["dead"] for b in blocks) \
            or (opens is not None and opens["dead"])
        if in_dead:
            if opens is not None and not re.search(
                    r"\b(fi|done)\b", line):
                blocks.append(opens)
            continue
        segments = _segments(line)
        for idx, (operator, segment) in enumerate(segments):
            seg = segment.strip()
            seg = re.sub(r"^(then|do)\s+", "", seg)
            if operator == "||":
                continue
            # Shell-state mutations poison/swallow what follows.
            if re.match(r"^set\s+\+[A-Za-z]*e\b", seg) \
                    or re.match(r"^set\s+\+o\s+errexit\b", seg):
                set_e = False
                continue
            if re.match(r"^set\s+-[A-Za-z]*e\b", seg) \
                    or re.match(r"^set\s+-o\s+errexit\b", seg):
                set_e = True
                continue
            if re.match(r"^(eval|trap)\b", seg) and (
                    seg.startswith("eval")
                    or re.search(r"\b(ERR|EXIT)\b", seg)):
                # eval 可改 set +e/重定义解释器；trap ERR/EXIT
                # 吞失败。此后调用一律不计数（fail-closed）。
                poisoned = True
                continue
            if re.match(r"^alias\s+(python3|node)=", seg):
                poisoned = True
                continue
            if re.match(r"^(exit|exec)\b", seg) \
                    and operator in (None, ";", "&&"):
                if blocks:
                    blocks[-1]["exit_seen"] = True
                    if blocks[-1]["true_branch"]:
                        # if true; then exit 0; check; fi 里
                        # exit 后的同块调用永不执行。
                        blocks[-1]["dead"] = True
                else:
                    dead = True
                break
            if poisoned or not set_e:
                continue
            match = CALL_RE.match(seg)
            if not match and idx > 0:
                prev = segments[idx - 1][1].strip()
                if operator == "&&" and re.fullmatch(
                        r"cd\s+(?:\./)?tools", prev):
                    match = BARE_CALL_RE.match(seg)
            if not match:
                continue
            # What follows decides whether failure still fails:
            # `|| anything` handles it; `&` backgrounds; `|`
            # makes pipe status the last command's; `&& next`
            # under bash -e does NOT exit when this call fails
            # (non-final list member) unless the chain is the
            # script's last top-level statement, whose status
            # is the script's exit code.
            if idx + 1 < len(segments):
                next_operator = segments[idx + 1][0]
                if next_operator in ("&", "|", "||"):
                    continue
                if next_operator == "&&":
                    later_ops = [op for op, _ in segments[idx + 1:]]
                    if "||" in later_ops or not last or blocks:
                        continue
            called.add(match.group(1))
        if opens is not None and not re.search(r"\bfi\b|\bdone\b", line):
            blocks.append(opens)
        elif opens is not None and opens["true_branch"] \
                and re.search(r"\bexit\b", line) \
                and re.search(r"\bfi\b", line):
            # if true; then exit 0; fi 单行形：其后全死。
            dead = True
    return called


def called_in_run(run):
    """check_* 子集（coverage 门口径）。"""
    return {name for name in gating_calls_in_run(run)
            if name.startswith("check_")}


def workflow_files(root=ROOT):
    """枚举 workflow 文件；大小写变体一律收进来判红（见
    check_workflow_secrets.workflow_variant_files），此处只认
    标准名做覆盖计数，变体文件由秘密门拒。"""
    directory = os.path.join(root, ".github", "workflows")
    try:
        names = os.listdir(directory)
    except OSError:
        return []
    return [os.path.join(directory, name) for name in sorted(names)
            if name.endswith((".yml", ".yaml"))]


def _publish_closure(jobs):
    """发布 job + 其 needs 闭包；无发布 job 的 workflow 里任何
    job 红了都不拦发布，调用一律不计数（孤儿 job 假绿）。
    publish 的 if 含 always() 时 gate 红也发布，闭包不计数
    （hunt8 第16队 P2-4）。"""
    publish = [name for name in jobs
               if name in ("release", "publish")]
    if not publish:
        return set()
    for name in publish:
        cond = _norm_expr((jobs.get(name) or {}).get("if"))
        if "always()" in cond:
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
            if not _step_gating(job):
                continue
            for step in job.get("steps") or []:
                if isinstance(step, dict) \
                        and _step_gating(step, job):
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
