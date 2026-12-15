#!/usr/bin/env python3
"""发布新鲜度门：旧 run 重跑/排队落后的 run 不许降级发布。

bug-hunt6 第14队：旧 run 重跑时 rollback_counter 用
max(pack+1, run_id*100+attempt) 仍铸新高计数，但内容是旧
的——降级发布还把回滚计数锁死在旧内容上。main/launcher
两个 workflow 同抢 latest 也有同族竞态。

本门在任何 latest/pack 变更之前查：本 run 的 GITHUB_SHA
是否仍是分支头；不是头时用 compare API 看中间提交改了
哪些文件——只改了不触发本 workflow 的文件（如文档）则
产物内容不变，仍可发布；改了触发面文件则已被新 run
取代，跳过发布（fresh=false，workflow 写 summary）；
compare 失败/分叉/文件数截断一律 fail-closed 跳过。

用法（workflow release/publish job 内，GH_TOKEN 只在该
job 出现）：
  python3 tools/release_freshness.py main.yml
输出 fresh=true|false 到 $GITHUB_OUTPUT（无则 stdout）。
退出码恒 0：跳过发布不是构建失败，新 run 会发布；查不
清时 fresh=false 并 ::warning:: 明说。
"""
import fnmatch
import json
import os
import re
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_patterns(workflow, root=ROOT):
    """push.paths 清单（极简文本解析：release job 在 pip 安装
    前就要跑本门，不依赖 PyYAML）。只认本仓 workflow 的
    固定缩进形态，解析不出返回空表（decide 侧 fail-closed
    由调用方查空）。"""
    path = os.path.join(root, ".github", "workflows", workflow)
    patterns = []
    in_push = in_paths = False
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if re.match(r"^  push:\s*$", line):
                in_push, in_paths = True, False
                continue
            if in_push and re.match(r"^    paths:\s*$", line):
                in_paths = True
                continue
            if in_paths:
                match = re.match(r"^      -\s+'([^']+)'\s*$", line)
                if match:
                    patterns.append(match.group(1))
                    continue
                if line.strip() and not line.startswith("      "):
                    break
    return patterns


def _matches(patterns, path):
    """GitHub paths 语义子集（与 check_workflow_paths 同口径）。"""
    result = None
    for raw in patterns:
        negated = raw.startswith("!")
        pattern = raw[1:] if negated else raw
        if "/" not in pattern:
            body = r"(?:^|.*/)" + fnmatch.translate(pattern)
        else:
            body = fnmatch.translate(pattern).replace("[^/]*", ".*")
        if re.match(body, path):
            result = not negated
    return bool(result)


def decide(sha, head, compare_status, changed_files, patterns):
    """(fresh, reason) 纯判定，自测钉住。"""
    if not sha or not head:
        return False, "missing sha/head"
    if sha == head:
        return True, "branch head"
    if compare_status not in ("ahead", "identical"):
        # diverged/behind/未知：本 run 不在分支历史前进线上。
        return False, "compare status %s" % compare_status
    if changed_files is None or len(changed_files) >= 300:
        return False, "compare file list truncated/unknown"
    triggering = [f for f in changed_files if _matches(patterns, f)]
    if triggering:
        return False, "superseded by newer triggering change: %s" % (
            ", ".join(triggering[:3]))
    return True, "head moved only in non-triggering files"


def _api(path, token):
    request = urllib.request.Request(
        "https://api.github.com" + path,
        headers={"Authorization": "Bearer " + token,
                 "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28"})
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.loads(response.read().decode("utf-8"))


def main(argv):
    workflow = argv[1] if len(argv) > 1 else "main.yml"
    sha = os.environ.get("GITHUB_SHA", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    ref = os.environ.get("GITHUB_REF_NAME", "")
    token = os.environ.get("GH_TOKEN", "")
    fresh, reason = False, "not checked"
    try:
        if not (sha and repo and ref and token):
            raise ValueError("GITHUB_SHA/REPOSITORY/REF_NAME/"
                             "GH_TOKEN incomplete")
        if not load_patterns(workflow):
            raise ValueError("no push paths parsed for %s" % workflow)
        head = _api("/repos/%s/commits/%s" % (repo, ref),
                    token)["sha"]
        if sha == head:
            fresh, reason = decide(sha, head, "identical", [],
                                   load_patterns(workflow))
        else:
            compare = _api(
                "/repos/%s/compare/%s...%s" % (repo, sha, head),
                token)
            files = [entry.get("filename", "")
                     for entry in compare.get("files") or []]
            fresh, reason = decide(
                sha, head, compare.get("status", ""), files,
                load_patterns(workflow))
    except Exception as exc:  # 查不清 fail-closed 跳过发布
        fresh, reason = False, "freshness check failed: %s" % (
            type(exc).__name__)
    print("release freshness: fresh=%s (%s)"
          % (str(fresh).lower(), reason))
    if not fresh:
        print("::warning::release superseded or unverifiable; "
              "skipping latest/pack publish (%s)" % reason)
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as fh:
            fh.write("fresh=%s\n" % str(fresh).lower())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
