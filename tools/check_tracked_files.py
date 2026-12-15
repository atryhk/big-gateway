#!/usr/bin/env python3
"""未跟踪文件入仓门禁（bug-hunt7 第16队 P2-4）。

fix5 时三仓各 82 个未跟踪文件靠快照纪律兜底：本地 HEAD 与
发布快照差 82 文件，普通 git push 推 HEAD、或快照工具漏带
未跟踪，CI 立刻缺文件红/功能缺失，且本地全绿测不出。仓内
此前无任何门禁守这件事。

本门两条，任一红：
  * 工作树里有未跟踪未忽略文件（git ls-files --others
    --exclude-standard 非空）：本地提交/快照前必须先入仓；
    CI 干净 checkout 里恒空。真要留本地文件请进 .gitignore
    并说明，不要靠未跟踪状态藏产品文件。
  * workflow 文本引用的 tools//launcher/ 路径不在 git
    ls-files --cached 集合里：CI checkout 只有已入仓文件，
    引用未入仓文件等于发布链缺件（引用本脚本自身同理）。

Run: python3 tools/check_tracked_files.py
自测: python3 -m unittest tools.test_check_tracked_files
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# workflow 里引用的仓内路径（tools/launcher 开头，带扩展名）。
REF_RE = re.compile(
    r"(?<![\w./-])((?:tools|launcher)/[A-Za-z0-9_./-]+\."
    r"(?:py|js|sh|json|txt|c|h|map))(?![\w./-])")


def _git(root, *args):
    out = subprocess.check_output(
        ["git", "-C", root, "ls-files"] + list(args),
        text=True, stderr=subprocess.DEVNULL)
    return [line for line in out.splitlines() if line]


def referenced_paths(root=ROOT):
    """全部 workflow 文本引用的 tools/launcher 路径集合。"""
    refs = set()
    directory = os.path.join(root, ".github", "workflows")
    try:
        names = os.listdir(directory)
    except OSError:
        return refs
    for name in names:
        if not name.endswith((".yml", ".yaml")):
            continue
        with open(os.path.join(directory, name),
                  encoding="utf-8") as fh:
            refs.update(REF_RE.findall(fh.read()))
    # 通配引用（tools/check_*.py）不是具体路径，REF_RE 的
    # 字符集不含 *，天然不收；golden/** 同理。
    return refs


def check(root=ROOT, tracked=None, untracked=None, refs=None):
    """违规清单（空=过）；参数可注入供自测变异。"""
    fails = []
    if untracked is None:
        untracked = _git(root, "--others", "--exclude-standard")
    if untracked:
        fails.append(
            "未跟踪未忽略文件 %d 个必须入仓（或进 .gitignore "
            "并说明）：%s%s" % (
                len(untracked), ", ".join(sorted(untracked)[:10]),
                " …" if len(untracked) > 10 else ""))
    if tracked is None:
        tracked = _git(root, "--cached")
    if refs is None:
        refs = referenced_paths(root)
    missing = sorted(set(refs) - set(tracked))
    if missing:
        fails.append(
            "workflow 引用的文件未入仓 %d 个（CI checkout 里"
            "不存在）：%s" % (len(missing), ", ".join(missing)))
    return fails


def main():
    try:
        fails = check()
    except (OSError, subprocess.CalledProcessError) as exc:
        print("FAIL: git ls-files 不可用（%s），入仓状态查不清，"
              "fail-closed" % type(exc).__name__)
        return 1
    for fail in fails:
        print("FAIL:", fail)
    if fails:
        return 1
    print("PASS: 无未跟踪文件，workflow 引用全部已入仓")
    return 0


if __name__ == "__main__":
    sys.exit(main())
