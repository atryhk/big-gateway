#!/usr/bin/env python3
"""console_plain 旁路补门（hunt8 第16队 P2-3，tools 侧）。

Go 侧 console_plain_test.go 扫渲染面 + log 语句文本，残留
同根旁路：间接变量/helper 返回禁词、字符串拼接拆词、
\\u 转义、语句提取被串内括号截断、consoleText 编码变量
换声明形式不登记、条件分支文案不在默认渲染面。

本门换口径：扫全部非测试 .go 的**字符串字面量值**（解码
转义、拼接相邻字面量），禁词表与 Go 侧同源
（check_thin_launcher COMMON + CONSOLE_ONLY）。字面量在
定义处即被抓，间接变量/helper/分支文案无处藏；注释不扫
（不渲染、不进二进制，存量技术义注释不误伤）。
consoleText( 全部出现点逐一登记对账：任何声明形式
（var 块/顶格 var/类型标注/函数内 :=）的变量名必须在
console_plain_test.go 的 registered 表里，未登记形态
（裸调用/嵌套）直接红。

Run: python3 tools/check_console_plain.py
自测: python3 -m unittest tools.test_check_console_plain
"""
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _banned():
    try:
        from tools.check_thin_launcher import (
            COMMON_SELF_REPORT, CONSOLE_ONLY_WORDS)
    except ImportError:
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        from check_thin_launcher import (
            COMMON_SELF_REPORT, CONSOLE_ONLY_WORDS)
    return COMMON_SELF_REPORT + CONSOLE_ONLY_WORDS


BANNED = _banned()


def _decode_go_string(body):
    """解码 Go 解释型字符串体（\\u/\\x/常见转义）。"""
    def sub(match):
        esc = match.group(1)
        if esc.startswith("u"):
            return chr(int(esc[1:], 16))
        if esc.startswith("U"):
            return chr(int(esc[1:], 16))
        if esc.startswith("x"):
            return chr(int(esc[1:], 16))
        return {"n": "\n", "t": "\t", "r": "\r", "\\": "\\",
                '"': '"', "'": "'", "`": "`", "a": "\a",
                "b": "\b", "f": "\f", "v": "\v"}.get(esc, esc)
    return re.sub(r"\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}"
                  r"|x[0-9a-fA-F]{2}|.)", sub, body)


def go_string_literals(text):
    """[(解码值, 起始偏移)]：解释型/原始字符串，跳注释与 rune。"""
    literals = []
    i, n = 0, len(text)
    while i < n:
        if text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end + 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        elif text[i] == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    break
                j += 1
            literals.append((_decode_go_string(text[i + 1:j]), i))
            i = j + 1
        elif text[i] == "`":
            end = text.find("`", i + 1)
            if end < 0:
                break
            literals.append((text[i + 1:end], i))
            i = end + 1
        elif text[i] == "'":
            j = i + 1
            while j < n and text[j] != "'":
                j += 2 if text[j] == "\\" else 1
            i = j + 1
        else:
            i += 1
    return literals


def _contains_banned(value):
    low = value.lower()
    return [word for word in BANNED
            if word in value or word.lower() in low]


def scan_go_text(name, text):
    """一份 .go 源码的字面量禁词违规（拼接拆词同判）。"""
    fails = []
    literals = go_string_literals(text)
    for value, _pos in literals:
        for word in _contains_banned(value):
            fails.append("%s: 字符串字面量含禁词 %s" % (name, word))
    # 相邻字面量拼接（"蜜" + "罐…"、跨行 +）：按源码中
    # 字面量之间只有空白/+ 连接的链拼起来再扫。
    chain = ""
    prev_end = None
    spans = []
    for value, pos in literals:
        spans.append((value, pos))
    for idx, (value, pos) in enumerate(spans):
        if idx == 0:
            chain = value
            continue
        between = text[spans[idx - 1][1]:pos]
        # between 含上一字面量本体；只看其尾部连接符。
        tail = between[between.rfind('"') + 1:] \
            if '"' in between else between
        if re.fullmatch(r"[\s+]*", tail) and "+" in tail:
            chain += value
        else:
            for word in _contains_banned(chain):
                if not any(word in f for f in fails):
                    fails.append("%s: 拼接字面量含禁词 %s"
                                 % (name, word))
            chain = value
    for word in _contains_banned(chain):
        if not any(word in f for f in fails):
            fails.append("%s: 拼接字面量含禁词 %s" % (name, word))
    return fails


ASSIGN_RE = re.compile(
    r"(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*"
    r"(?:[A-Za-z_][A-Za-z0-9_.]*\s*)?(?::=|=)\s*consoleText\s*\(")


def registration_violations(text, registered):
    """consoleText( 出现点登记对账（任意声明形式）。"""
    fails = []
    assigned = {}
    for match in ASSIGN_RE.finditer(text):
        assigned[match.end()] = match.group(1)
    for match in re.finditer(r"consoleText\s*\(", text):
        before = text[max(0, match.start() - 40):match.start()]
        if re.search(r"func\s+$", before):
            continue  # 定义处
        name = assigned.get(match.end())
        if name is None:
            fails.append("consoleText( 未登记形态出现"
                         "（非赋值调用，渲染面不可见）")
        elif name not in registered:
            fails.append("consoleText 变量 %s 未在 "
                         "console_plain_test.go registered 登记"
                         % name)
    return fails


def registered_names(root=ROOT):
    path = os.path.join(root, "console_plain_test.go")
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return None
    match = re.search(r"registered\s*:=\s*map\[string\]bool\{(.*?)\}",
                      text, re.S)
    if not match:
        return None
    return set(re.findall(r'"([A-Za-z0-9_]+)"\s*:\s*true',
                          match.group(1)))


def check(root=ROOT):
    fails = []
    files = [f for f in sorted(glob.glob(os.path.join(root, "*.go")))
             if not f.endswith("_test.go")]
    if not files:
        return ["无非测试 .go 文件，console_plain 补门盲"]
    for path in files:
        with open(path, encoding="utf-8") as fh:
            fails += scan_go_text(os.path.basename(path), fh.read())
    registered = registered_names(root)
    if registered is None:
        fails.append("console_plain_test.go registered 表读不到")
    else:
        for path in files:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            if "consoleText(" in text:
                fails += ["%s: %s" % (os.path.basename(path), f)
                          for f in registration_violations(
                              text, registered)]
    return fails


def main():
    fails = check()
    for fail in fails:
        print("FAIL:", fail)
    if fails:
        return 1
    print("PASS: console 字面量面无禁词（间接/拼接/转义/分支"
          "同判），consoleText 登记齐全")
    return 0


if __name__ == "__main__":
    sys.exit(main())
