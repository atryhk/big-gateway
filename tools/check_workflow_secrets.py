#!/usr/bin/env python3
"""构建流水线秘密门禁（bug-hunt P0-1）。

workflow_dispatch 输入会编译进产物、随公开 pack 发布、且在 run
页面可见，所以秘密（隧道凭据、TG token、订阅 token、任意高级
JSON）绝不许做 dispatch 输入；release job 只许 push 事件发布，
手动定制构建只留 artifact。顶层权限只读，写权限只给 release。

Run: python3 tools/check_workflow_secrets.py
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN = os.path.join(ROOT, ".github", "workflows", "main.yml")

# 名字里带这些词的 dispatch 输入一律拒绝（宁可误拦改名，不可泄密）。
SECRET_WORDS = ("token", "secret", "auth", "password", "passwd",
                "credential", "chat_id", "advanced", "api_key", "apikey")


def dispatch_inputs(text):
    m = re.search(r"^  workflow_dispatch:\n(.*?)^\S", text,
                  re.M | re.S)
    if not m:
        return []
    return re.findall(r"^      ([A-Za-z0-9_]+):\s*$", m.group(1), re.M)


def main():
    text = open(MAIN, encoding="utf-8").read()
    fails = []
    for name in dispatch_inputs(text):
        low = name.lower()
        if any(w in low for w in SECRET_WORDS):
            fails.append("dispatch 输入 %s 疑似秘密：秘密只许面板环境"
                         "变量/控制台，绝不编译进公开产物" % name)
    # release/publish job 必须认 push 事件。
    idx = max(text.find("\n  release:"), text.find("\n  publish:"))
    if idx < 0:
        fails.append("找不到 release/publish job")
        rel = ""
    else:
        rel = text[idx:]
    if "github.event_name == 'push'" not in rel:
        fails.append("release job 未限定 push 事件：手动构建会覆盖公开 pack")
    # 顶层权限只读；contents: write 只许出现在 release job 段内。
    head = text[:text.index("\njobs:")]
    if re.search(r"^permissions:\n  contents: write", head, re.M):
        fails.append("顶层 permissions 是 contents: write，应为 read")
    if text.count("contents: write") != rel.count("contents: write"):
        fails.append("contents: write 出现在 release job 之外")
    for f in fails:
        print("FAIL:", f)
    if fails:
        return 1
    print("PASS: dispatch 无秘密输入、release 只认 push、写权限只在 release")
    return 0


if __name__ == "__main__":
    sys.exit(main())
