#!/usr/bin/env python3
"""源码面凭据扫描（bug-hunt4 第14队：扫描形态/覆盖不全）。

二进制面已有 check_binary_hygiene；源码面此前只有启动器单文件
64-hex 检查，种子/令牌粘进任意源码、workflow、文档都无人拦。
本门禁扫 git 跟踪+未跟踪未忽略的全部文本文件（CI 里即跟踪面），
只报文件+类别+计数，绝不打印命中值：

  * PEM 私钥（须带 base64 体，旧式 Proc-Type 头形态含在内；
    只有 BEGIN 头不算，运行时生成钥的头字面量合法）。
  * TG bot token / GitHub token（classic+fine-grained）/ AWS
    access key / Slack token / Google API key / JWT 形状。
  * 种子形状：seed/signing-key/private-key/edge-token 类变量
    被赋 44 字 base64（32 字节 Ed25519 种子/公钥同形）或
    64-hex 或 88 字 base64（64 字节私钥）字面量；
    MANIFEST_SIGNING_KEY/EDGE_TOKEN 在 workflow/文档里被赋
    非 ${{ }} 表达式字面量。
  * 裸 44 字 base64 引号字面量：只许出现在公钥白名单上下文
    （UPDATE_KEYS / manifestPubKeys 块内）；块外出现即拦——
    种子与公钥同形，块外 44 字 base64 无法自证是公钥。

已声明取舍的豁免（路径+类别精确匹配，新增豁免须改本文件并
说明理由；豁免只免形状，不免其他类别）：
  * classic 启动器 TG 形状：用户裁定的硬编码通知回退，
    团队已知、不在此重复计分（值绝不回显）。
  * tools/test_check_binary_hygiene.py Slack 形状：门禁自测
    的假夹具。

Run: python3 tools/check_source_credentials.py
自测: python3 -m unittest tools.test_check_source_credentials
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SHAPES = {
    "pem-private-key": re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[ \t]*\r?\n"
        r"(?:(?:Proc-Type|DEK-Info|Comment|Version):[^\r\n]*\r?\n)*"
        r"(?:[ \t]*\r?\n)?[A-Za-z0-9+/=]{40,}"),
    "tg-bot-token": re.compile(r"\b[0-9]{8,10}:[A-Za-z0-9_-]{35}\b"),
    "github-token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "github-pat": re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    "aws-access-key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "slack-token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "google-api-key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "jwt": re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
        r"\.[A-Za-z0-9_-]{10,}\b"),
    # 种子/私钥变量赋字面量：44 字 base64 / 64-hex / 88 字 base64。
    "seed-literal": re.compile(
        r"(?i)(?:seed|signing[_-]?key|private[_-]?key|edge[_-]?token"
        r"|manifest[_-]?signing)[A-Za-z0-9_]*\s*[:=]\s*"
        r"[\"'](?:[A-Za-z0-9+/]{43}=|[0-9a-f]{64}"
        r"|[A-Za-z0-9+/]{86}==)[\"']"),
    # secret 名被赋非表达式字面量（workflow env/文档示例粘真值）。
    "secret-env-literal": re.compile(
        r"(?m)^[ \t-]*(?:MANIFEST_SIGNING_KEY|EDGE_TOKEN)\s*[:=]\s*"
        r"(?!\$\{\{)(?![\"']?\$\{\{)[\"']?[A-Za-z0-9+/=_-]{16,}"),
}
B64_44 = re.compile(r"[\"'][A-Za-z0-9+/]{43}=[\"']")
# 公钥白名单块：块内 44 字 base64 是发布公钥，合法。
PUBKEY_BLOCKS = (
    re.compile(r"(?ms)^UPDATE_KEYS = \(.*?\)"),
    re.compile(r"(?ms)^const UPDATE_KEYS = \[.*?\];"),
    re.compile(r"(?ms)manifestPubKeys\s*=\s*\[\]string\{.*?\}"),
)

# (相对路径, 类别) 精确豁免，理由见模块 docstring。
EXEMPTIONS = {
    ("launcher/python/classic/app.py", "tg-bot-token"),
    ("launcher/node/classic/index.js", "tg-bot-token"),
    ("tools/test_check_binary_hygiene.py", "slack-token"),
}
# 本文件与自测含形状正则/假夹具构造，不自扫（形状串本身不是凭据，
# 自测用拼接构造假值，仍整文件豁免避免自指误报）。
SELF_FILES = {
    "tools/check_source_credentials.py",
    "tools/test_check_source_credentials.py",
    "tools/check_workflow_secrets.py",
    "tools/check_binary_hygiene.py",
    "tools/validate_dispatch_inputs.py",
}
SKIP_SUFFIXES = ("go.sum", "package-lock.json", ".png", ".jpg",
                 ".so", ".bin", ".woff2", ".ico", ".gif", ".zip")
MAX_BYTES = 4 * 1024 * 1024


# 快速预检子串：大文件（retired_*.go 等）先用 `in` 挡掉
# 绝大多数形状正则，扫描从十几秒降到秒级。
GUARDS = {
    "pem-private-key": "PRIVATE KEY",
    "tg-bot-token": ":",
    "github-token": "gh",
    "github-pat": "github_pat_",
    "aws-access-key": "AKIA",
    "slack-token": "xox",
    "google-api-key": "AIza",
    "jwt": "eyJ",
    "seed-literal": "=",
    "secret-env-literal": ("TOKEN", "SIGNING_KEY"),
}


def scan_text(rel, text):
    """一份文本的违规 [(类别, 计数)]，不含命中值。"""
    hits = []
    for category, pattern in SHAPES.items():
        if (rel, category) in EXEMPTIONS:
            continue
        guard = GUARDS.get(category)
        if guard and not any(g in text for g in
                             (guard if isinstance(guard, tuple)
                              else (guard,))):
            continue
        count = len(pattern.findall(text))
        if count:
            hits.append((category, count))
    rest = text
    for block in PUBKEY_BLOCKS:
        rest = block.sub("", rest)
    count = len(B64_44.findall(rest))
    if count:
        hits.append(("b64-44-outside-pubkey-allowlist", count))
    return hits


def source_files(root=ROOT):
    """git 跟踪+未跟踪未忽略文件；无 git 时退化为目录遍历。"""
    try:
        out = subprocess.check_output(
            ["git", "-C", root, "ls-files", "--cached", "--others",
             "--exclude-standard"], text=True,
            stderr=subprocess.DEVNULL)
        return sorted(set(out.splitlines()))
    except (OSError, subprocess.CalledProcessError):
        found = []
        for base, dirs, names in os.walk(root):
            dirs[:] = [d for d in dirs if d != ".git"]
            for name in names:
                found.append(os.path.relpath(
                    os.path.join(base, name), root))
        return sorted(found)


def main():
    fails = []
    scanned = 0
    for rel in source_files():
        if rel in SELF_FILES or rel.endswith(SKIP_SUFFIXES):
            continue
        path = os.path.join(ROOT, rel)
        try:
            if os.path.getsize(path) > MAX_BYTES:
                continue
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
        except (OSError, UnicodeDecodeError):
            continue
        scanned += 1
        for category, count in scan_text(rel, text):
            fails.append("%s: %s x%d（值不打印；真凭据请立即轮换"
                         "并改走 secret/面板变量）"
                         % (rel, category, count))
    for fail in fails:
        print("FAIL:", fail)
    if fails:
        return 1
    print("PASS: 源码面凭据扫描干净（%d 文件，含种子形状与公钥"
          "白名单外 44 字 base64）" % scanned)
    return 0


if __name__ == "__main__":
    sys.exit(main())
