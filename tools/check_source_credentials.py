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

hunt8 第20队补：运行时秘密名（TUNNEL_SECRET/ACCESS_TOKEN/
UDP_MASK_KEY/NOTIFY_TOKEN/ADMIN_PASSWORD/MODULE_KEY 等）
无引号 env/YAML/URL query/Dockerfile ENV/k8s value/YAML
锚点形态同判、大小写不敏感、值含点；裸值形状（文档裸
64-hex、SEED=<64hex>、等号后裸 44 base64、裸 43
base64url/88 base64、.rst/.sh 文档面）；UUID 名绑定；
豁免收窄（哈希文件只免 b64-44 一类、公钥块只免首块且
条数上限、自测文件豁免删除改拼接夹具）；反引号/三引号、
PGP PEM/32 字折行、GOCSPX/sk_live/xapp、UTF-16 NUL。

语法族覆盖（bug-hunt7 第20队）：YAML 冒号种子、Go :=/类型
名、Python 类型标注/括号/bytes 前缀、下标赋值
environ["EDGE_TOKEN"]=、YAML 块标量（值在下一行）、缩进
PEM、裸 44 字 base64、文档面裸引号 64-hex、password/token
类通用变量名赋值，全部同判。哈希文件豁免只认精确路径
（go.sum/tunnelwrap/go.sum/三份 node package-lock），任意
目录同名文件不豁免，且哈希文件仍扫非哈希类凭据形状
（lock 里 resolved URL 带 token 同样红）。SELF_FILES 整
文件豁免已删：五份门禁文件照扫，只对自测夹具的
secret-env-literal 一类精确豁免。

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
        r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[ \t]*\r?\n"
        r"(?:[ \t]*(?:Proc-Type|DEK-Info|Comment|Version):"
        r"[^\r\n]*\r?\n)*"
        r"(?:[ \t]*\r?\n)?[ \t]*[A-Za-z0-9+/=]{32,}"),
    "google-oauth-secret": re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{20,}\b"),
    "stripe-live-key": re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"),
    "slack-app-token": re.compile(r"\bxapp-[A-Za-z0-9-]{10,}\b"),
    "tg-bot-token": re.compile(r"\b[0-9]{8,10}:[A-Za-z0-9_-]{35}\b"),
    "github-token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "github-pat": re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    "aws-access-key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "slack-token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "google-api-key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "jwt": re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
        r"\.[A-Za-z0-9_-]{10,}\b"),
    # 种子/私钥变量赋字面量：44 字 base64 / 43 字 base64url
    # （无填充）/ 64-hex / 88 字 base64（含 urlsafe 变体）。
    "seed-literal": re.compile(
        r"(?i)(?:seed|signing[_-]?key|private[_-]?key|edge[_-]?token"
        r"|manifest[_-]?signing)[A-Za-z0-9_]*"
        # := / : (YAML) / = / 类型标注 seed: str = / Go 类型名
        # const seed string =，值可带括号与 bytes 前缀。
        r"(?:\s*:\s*[A-Za-z_][A-Za-z0-9_.]*\s*=|\s*:=|\s*[:=]"
        r"|\s+[A-Za-z_][A-Za-z0-9_.]*\s*=)\s*\(?\s*b?"
        r"(?:\"\"\"|\x27\x27\x27|[\"'`])"
        r"(?:[A-Za-z0-9+/]{43}=|[A-Za-z0-9_-]{43}=?"
        r"|[0-9a-fA-F]{64}|[A-Za-z0-9+/]{86}==|[A-Za-z0-9_-]{86}==?)"
        r"(?:\"\"\"|\x27\x27\x27|[\"'`])"
        # 裸种子值：SEED=<64hex> / seed: <44 base64>（无引号）。
        r"|(?:seed|signing[_-]?key|private[_-]?key)"
        r"[A-Za-z0-9_]*\s*[:=]\s*"
        r"(?:[0-9a-fA-F]{64}|[A-Za-z0-9+/]{43}=|[A-Za-z0-9_-]{43})"
        r"(?![A-Za-z0-9+/=_-])"),
    # 通用秘密变量名（password/token/secret/api-key 等）赋
    # 64-hex/44-base64/长令牌字面量：种子类名之外的日常写法。
    "generic-secret-literal": re.compile(
        r"(?i)(?:password|passwd|secret|credential|api[_-]?key"
        r"|auth[_-]?token|access[_-]?token|token)"
        r"[A-Za-z0-9_]*\s*(?::=|[:=])\s*\(?\s*b?"
        r"(?:\"\"\"|\x27\x27\x27|[\"'`])"
        r"(?:[0-9a-fA-F]{64}|[A-Za-z0-9+/]{43}="
        r"|[A-Za-z0-9+/]{86}==|[A-Za-z0-9_-]{86}==?"
        r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
        r"|[A-Za-z0-9_-]{32,})(?:\"\"\"|\x27\x27\x27|[\"'`])"),
    # 通用秘密名无引号裸值：password=<20+ 混合字母数字>。
    "generic-secret-bare": re.compile(
        r"(?i)(?:password|passwd|secret|credential|api[_-]?key"
        r"|auth[_-]?token|access[_-]?token)"
        r"[A-Za-z0-9_]*\s*[:=]\s*[\"']?"
        r"(?=[A-Za-z0-9+/=_.-]*[0-9])"
        r"(?=[A-Za-z0-9+/=_.-]*[A-Za-z])"
        r"[A-Za-z0-9+/=_.-]{20,}(?![A-Za-z0-9+/=_.-])"),
    # UUID 名绑定（UUID 即 HY2/VLESS/VMess 凭据本体）。
    "uuid-literal": re.compile(
        r"(?i)(?:uuid|hy2[_-]?password|vless[_-]?id|vmess[_-]?id)"
        r"[A-Za-z0-9_]*\s*[:=]\s*[\"']?"
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"),
    # secret 名被赋非表达式字面量：YAML 无引号/引号键、流式
    # 映射、export 行、行内 env 赋值、JSON 键同判（旧版只认
    # 行首裸名，export EDGE_TOKEN=... 直接绕过）。
    "secret-env-literal": re.compile(
        r"(?im)(?:^|[\s{,;?&])(?:export\s+)?[\"']?"
        r"(?:MANIFEST_SIGNING_KEY|EDGE_TOKEN|TUNNEL_SECRET"
        r"|ACCESS_TOKEN|UDP_MASK_KEY|NOTIFY_TOKEN|TG_BOT_TOKEN"
        r"|ADMIN_PASSWORD|MODULE_KEY|CODEC_KEY|API_PATH_SEED"
        r"|HY2_PASSWORD|OBFS_PASSWORD)[\"']?\s*[:=]\s*"
        r"(?:&[A-Za-z0-9_-]+\s+)?"
        r"(?!\$\{\{)(?![\"']?\$\{\{)[\"']?"
        r"[A-Za-z0-9+/=_.\-]{12,}"
        # 下标赋值 environ["EDGE_TOKEN"] = "..."（名后是 "]）。
        r"|(?:environ|env|getenv)\s*\[\s*[\"']"
        r"(?:MANIFEST_SIGNING_KEY|EDGE_TOKEN|TUNNEL_SECRET"
        r"|ACCESS_TOKEN|UDP_MASK_KEY|NOTIFY_TOKEN|TG_BOT_TOKEN"
        r"|ADMIN_PASSWORD|MODULE_KEY|CODEC_KEY)[\"']\s*\]"
        r"\s*=\s*[\"'][A-Za-z0-9+/=_.\-]{12,}[\"']"
        # YAML 块标量：值在下一行缩进裸写。
        r"|^[ \t]*[\"']?(?:MANIFEST_SIGNING_KEY|EDGE_TOKEN"
        r"|TUNNEL_SECRET|ACCESS_TOKEN|UDP_MASK_KEY|NOTIFY_TOKEN"
        r"|TG_BOT_TOKEN|ADMIN_PASSWORD|MODULE_KEY|CODEC_KEY)"
        r"[\"']?\s*:\s*[>|][+-]?\s*\r?\n[ \t]+"
        r"(?!\$\{\{)[A-Za-z0-9+/=_.\-]{12,}"
        # Dockerfile ENV NAME value（空格形）。
        r"|^ENV\s+(?:MANIFEST_SIGNING_KEY|EDGE_TOKEN"
        r"|TUNNEL_SECRET|ACCESS_TOKEN|UDP_MASK_KEY|NOTIFY_TOKEN"
        r"|TG_BOT_TOKEN|ADMIN_PASSWORD|MODULE_KEY|CODEC_KEY)"
        r"\s+(?!\$)[A-Za-z0-9+/=_.\-]{12,}"
        # k8s env 列表：- name: EDGE_TOKEN / value: <值>。
        r"|name:\s*[\"']?(?:MANIFEST_SIGNING_KEY|EDGE_TOKEN"
        r"|TUNNEL_SECRET|ACCESS_TOKEN|UDP_MASK_KEY|NOTIFY_TOKEN"
        r"|TG_BOT_TOKEN|ADMIN_PASSWORD|MODULE_KEY|CODEC_KEY)"
        r"[\"']?\s*\r?\n\s*value:\s*[\"']?"
        r"(?!\$\{\{)[A-Za-z0-9+/=_.\-]{12,}"),
}
B64_44 = re.compile(
    r"[\"'](?:[A-Za-z0-9+/]{43}=|[A-Za-z0-9_-]{43}=?)[\"']")
# 裸 44 字 base64（无引号写进文档）：前后不得是引号/base64
# 字母表字符，避免与引号形重复计数、避免长串截段误报。
B64_44_BARE = re.compile(
    r"(?<![A-Za-z0-9+/\"'])[A-Za-z0-9+/]{43}="
    r"(?![A-Za-z0-9+/=])")
# 文档面（md/txt/yml/yaml/json/toml）裸引号 64-hex：代码面
# 有测试向量合法存在，只在文档面判；代码面靠种子/通用名。
DOC_HEX64 = re.compile(
    r"[\"'][0-9a-fA-F]{64}[\"']"
    r"|(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
DOC_SUFFIXES = (".md", ".txt", ".yml", ".yaml", ".json", ".toml",
                ".rst", ".sh", ".env", ".ini", ".cfg", ".conf",
                ".properties")
# 文档面裸 43 base64url（REALITY 私钥拼写）/裸+引号 88。
DOC_B64_43 = re.compile(
    r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])")
DOC_B64_88 = re.compile(
    r"[\"'][A-Za-z0-9+/]{86}==[\"']"
    r"|(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{86}==(?![A-Za-z0-9+/=])")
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
    # 自测文件豁免已删（hunt8 第20队 P2-5）：夹具改拼接
    # 构造，短令牌粘进自测文件同样红。
}
# 哈希清单文件精确路径：任意目录放同名文件不豁免（旧版
# endswith 判定，docs/package-lock.json/evilgo.sum 全放行）。
# 哈希文件仍扫非哈希类形状（见 scan_hash_text）。
HASH_FILES = {
    "go.sum",
    "tunnelwrap/go.sum",
    "launcher/node/classic/package-lock.json",
    "launcher/node/thin/package-lock.json",
    "launcher/node/offline/package-lock.json",
}
# 哈希文件里合法存在的类别（完整性哈希本身）。
# 只免完整性哈希本体一类：种子赋值/通用秘密/文档 hex64
# 在哈希文件里无合法来源，照扫（hunt8 第20队 P2-5）。
HASH_OK_CATEGORIES = {"b64-44-outside-pubkey-allowlist",
                      "doc-b64url-43", "doc-b64-88"}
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
    "aws-access-key": ("AKIA", "ASIA"),
    "slack-token": "xox",
    "google-api-key": "AIza",
    "jwt": "eyJ",
    # 预检不得比正则窄：YAML 冒号种子文件无 "=" 时旧预检
    # 直接跳过（hunt7 P2-1 第一项）。
    "seed-literal": ("=", ":"),
    "generic-secret-literal": ("=", ":"),
    "secret-env-literal": ("token", "signing_key", "tunnel_secret",
                           "udp_mask_key", "admin_password",
                           "module_key", "codec_key",
                           "api_path_seed", "hy2_password",
                           "obfs_password"),
    "generic-secret-bare": ("=", ":"),
    "uuid-literal": ("uuid", "hy2", "vless", "vmess"),
    "google-oauth-secret": "GOCSPX-",
    "stripe-live-key": "sk_live_",
    "slack-app-token": "xapp-",
}



_EXPANDED_SECRET_NAMES = {
    "TUNNEL_SECRET", "ACCESS_TOKEN", "UDP_MASK_KEY",
    "NOTIFY_TOKEN", "TG_BOT_TOKEN", "ADMIN_PASSWORD",
    "MODULE_KEY", "CODEC_KEY", "API_PATH_SEED",
    "HY2_PASSWORD", "OBFS_PASSWORD"}
_SECRET_NAME_RE = re.compile(
    r"(MANIFEST_SIGNING_KEY|EDGE_TOKEN|TUNNEL_SECRET"
    r"|ACCESS_TOKEN|UDP_MASK_KEY|NOTIFY_TOKEN|TG_BOT_TOKEN"
    r"|ADMIN_PASSWORD|MODULE_KEY|CODEC_KEY|API_PATH_SEED"
    r"|HY2_PASSWORD|OBFS_PASSWORD)", re.I)


def _count_shape(rel, category, pattern, text):
    """形状计数 + 面/值长过滤（防测试夹具假值误伤）。

    扩展运行时秘密名：文档/配置面值 >=20（UDP_MASK_KEY
    16-hex、ACCESS_TOKEN hex/uuid >=16 例外），代码面
    >=24；原 EDGE/MANIFEST 两名全文件照旧。代码标识符链
    （app.TunnelSecret）不是值。UUID/通用裸值在测试文件
    里是夹具，代码面只抓非测试文件（真值形状另有
    seed/b64/hex 类兜底）。"""
    matches = list(pattern.finditer(text))
    if category == "secret-env-literal":
        doc_face = rel.lower().endswith(DOC_SUFFIXES)
        count = 0
        for match in matches:
            frag = match.group(0)
            name_match = _SECRET_NAME_RE.search(frag)
            name = name_match.group(1).upper() \
                if name_match else ""
            value = re.split(r"[:=]\s*", frag)[-1] \
                .strip("\"\x27 \t")
            if not doc_face and re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_]*"
                    r"(\.[A-Za-z_][A-Za-z0-9_]*)+", value):
                continue
            if name not in _EXPANDED_SECRET_NAMES:
                count += 1
            elif doc_face:
                if len(value) >= 20 or (
                        name == "UDP_MASK_KEY" and len(value) >= 16
                        and re.fullmatch(r"[0-9a-fA-F]+", value)) or (
                        name == "ACCESS_TOKEN" and len(value) >= 16
                        and re.fullmatch(
                            r"[0-9a-fA-F-]+", value)):
                    count += 1
            elif len(value) >= 24:
                count += 1
        return count
    if category in ("uuid-literal", "generic-secret-bare"):
        if rel.endswith(("_test.go",)) or "/test_" in rel \
                or rel.startswith("tools/test_"):
            return 0
    return len(matches)

def scan_text(rel, text):
    """一份文本的违规 [(类别, 计数)]，不含命中值。"""
    hits = []
    lowered = text.lower()
    for category, pattern in SHAPES.items():
        if (rel, category) in EXEMPTIONS:
            continue
        guard = GUARDS.get(category)
        if guard and not any(g.lower() in lowered for g in
                             (guard if isinstance(guard, tuple)
                              else (guard,))):
            continue
        count = _count_shape(rel, category, pattern, text)
        if count:
            hits.append((category, count))
    rest = text
    for block in PUBKEY_BLOCKS.get(rel, ()):
        # 只免首块且条数上限 4（hunt8 P2-5：同文件再写一个
        # UPDATE_KEYS 块、或块内塞任意多 44 字串，不豁免）。
        match = block.search(rest)
        if match:
            entries = B64_44.findall(match.group(0))
            if len(entries) <= 4:
                rest = rest[:match.start()] + rest[match.end():]
    count = len(B64_44.findall(rest)) + len(B64_44_BARE.findall(rest))
    if count:
        hits.append(("b64-44-outside-pubkey-allowlist", count))
    if rel.lower().endswith(DOC_SUFFIXES):
        count = sum(
            1 for m in DOC_HEX64.finditer(rest)
            if not re.search(r"(?:sha256|sha512):$",
                             rest[max(0, m.start() - 8):m.start()]))
        if count:
            hits.append(("doc-hex64", count))
        bare43 = [c for c in DOC_B64_43.findall(rest)
                  if any(ch.isdigit() for ch in c)
                  and any(ch.isupper() for ch in c)
                  and any(ch.islower() for ch in c)]
        if bare43:
            hits.append(("doc-b64url-43", len(bare43)))
        count = len(DOC_B64_88.findall(rest))
        if count:
            hits.append(("doc-b64-88", count))
    return hits


def scan_hash_text(rel, text):
    """哈希清单文件：只报非哈希类凭据形状（TG/GitHub/PEM/
    secret 名赋值等），完整性哈希本身不判红。"""
    return [(category, count) for category, count
            in scan_text(rel, text)
            if category not in HASH_OK_CATEGORIES]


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
    if rel in HASH_FILES:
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
        path = os.path.join(ROOT, rel)
        try:
            size = os.path.getsize(path)
        except OSError:
            print("NOTE: %s 不存在/不可读，未扫" % rel)
            fails.append("%s: unscanned-missing" % rel)
            continue
        disposition = classify(rel, size)
        if disposition == "hash-note":
            try:
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
            except (OSError, UnicodeDecodeError):
                print("NOTE: %s 非 UTF-8 文本，未扫" % rel)
                fails.append("%s: unscanned-non-utf8" % rel)
                continue
            if "\x00" in text:
                print("NOTE: %s 含 NUL（疑似 UTF-16 无 BOM），未扫" % rel)
                fails.append("%s: unscanned-utf16-nul" % rel)
                continue
            scanned += 1
            for category, count in scan_hash_text(rel, text):
                fails.append("%s: %s x%d（哈希文件里的非哈希类"
                             "凭据形状；值不打印）"
                             % (rel, category, count))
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
        if "\x00" in text:
            print("NOTE: %s 含 NUL（疑似 UTF-16 无 BOM），未扫" % rel)
            fails.append("%s: unscanned-utf16-nul" % rel)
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
