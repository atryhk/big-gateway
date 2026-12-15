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
  * 裸 44 字 base64 / 43 字 base64url 引号字面量：只许出现在
    公钥白名单块内，且块与路径绑定（thin 启动器的
    UPDATE_KEYS、net_verify.go 的 releaseKeys、
    heying_manifest.go 的 manifestPubKeys）；别的文件里写个
    同名 UPDATE_KEYS 块不豁免（bug-hunt6 第14/20队）。
  * 跳过不静默：>4MB、二进制后缀、解码失败的文件逐一报告
    并判红（go.sum/package-lock 哈希文件除外，只报告）——
    凭据藏进大文件/zip/.so 不再等于没扫到。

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
    # 种子/私钥变量赋字面量：44 字 base64 / 43 字 base64url
    # （无填充）/ 64-hex / 88 字 base64（含 urlsafe 变体）。
    "seed-literal": re.compile(
        r"(?i)(?:seed|signing[_-]?key|private[_-]?key|edge[_-]?token"
        r"|manifest[_-]?signing)[A-Za-z0-9_]*\s*[:=]\s*"
        r"[\"'](?:[A-Za-z0-9+/]{43}=|[A-Za-z0-9_-]{43}=?"
        r"|[0-9a-fA-F]{64}|[A-Za-z0-9+/]{86}==|[A-Za-z0-9_-]{86}==?)"
        r"[\"']"),
    # secret 名被赋非表达式字面量：YAML 无引号/引号键、流式
    # 映射、export 行、行内 env 赋值、JSON 键同判（旧版只认
    # 行首裸名，export EDGE_TOKEN=... 直接绕过）。
    "secret-env-literal": re.compile(
        r"(?m)(?:^|[\s{,;])(?:export\s+)?[\"']?"
        r"(?:MANIFEST_SIGNING_KEY|EDGE_TOKEN)[\"']?\s*[:=]\s*"
        r"(?!\$\{\{)(?![\"']?\$\{\{)[\"']?[A-Za-z0-9+/=_-]{16,}"),
}
B64_44 = re.compile(
    r"[\"'](?:[A-Za-z0-9+/]{43}=|[A-Za-z0-9_-]{43}=?)[\"']")
# 公钥白名单块与路径绑定：块内 44 字 base64 是发布公钥。
# 同名块出现在别的文件不豁免——种子粘进任意文件再套个
# UPDATE_KEYS 壳不能自证是公钥。releaseKeys 是 Go 引擎侧
# 清单验签公钥表（G1 通电时与启动器 UPDATE_KEYS 同批填，
# 发布器对账见 publish_pack/publish_heying）。
PUBKEY_BLOCKS = {
    "launcher/python/thin/app.py": (
        re.compile(r"(?ms)^UPDATE_KEYS = \(.*?\)"),),
    "launcher/node/thin/index.js": (
        re.compile(r"(?ms)^const UPDATE_KEYS = \[.*?\];"),),
    "net_verify.go": (
        re.compile(
            r"(?ms)^var releaseKeys = \[\]string\{.*?\}"),),
    "heying_manifest.go": (
        re.compile(
            r"(?ms)^var manifestPubKeys = \[\]string\{.*?\}"),),
}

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
# 哈希清单文件：内容是完整性哈希不是凭据，只报告不判红。
HASH_FILES = ("go.sum", "package-lock.json")
# 二进制后缀：扫不了就报告+判红，不静默跳过（凭据藏 zip/.so
# 等于绕过源码面扫描；真要入仓二进制须在此显式豁免并说明）。
BINARY_SUFFIXES = (".png", ".jpg", ".jpeg", ".so", ".bin",
                   ".woff2", ".ico", ".gif", ".zip", ".gz",
                   ".tar", ".xz", ".7z", ".exe", ".dll", ".dylib")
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
    for block in PUBKEY_BLOCKS.get(rel, ()):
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


def classify(rel, size):
    """文件处置：scan / hash-note / unscanned(原因)。"""
    if rel.endswith(HASH_FILES):
        return "hash-note"
    if rel.lower().endswith(BINARY_SUFFIXES):
        return "unscanned:binary-suffix"
    if size > MAX_BYTES:
        return "unscanned:oversize-%d" % size
    return "scan"


def main():
    fails = []
    scanned = 0
    for rel in source_files():
        if rel in SELF_FILES:
            continue
        path = os.path.join(ROOT, rel)
        try:
            size = os.path.getsize(path)
        except OSError:
            print("NOTE: %s 不存在/不可读，未扫" % rel)
            fails.append("%s: unscanned-missing" % rel)
            continue
        disposition = classify(rel, size)
        if disposition == "hash-note":
            print("NOTE: %s 哈希清单文件，未扫凭据形状" % rel)
            continue
        if disposition != "scan":
            print("NOTE: %s %s，未扫" % (rel, disposition))
            fails.append(
                "%s: %s（未扫文件不静默放行：拆小/转文本，或在"
                "check_source_credentials.py 显式豁免并说明）"
                % (rel, disposition))
            continue
        try:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
        except (OSError, UnicodeDecodeError):
            print("NOTE: %s 非 UTF-8 文本，未扫" % rel)
            fails.append("%s: unscanned-non-utf8" % rel)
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
          "白名单外 44 字 base64/base64url）" % scanned)
    return 0


if __name__ == "__main__":
    sys.exit(main())
