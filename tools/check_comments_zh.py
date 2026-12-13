"""Find comment lines that are still in English.

The launchers were written with English comments and a Chinese-speaking operator
reads them. This lists every comment or docstring line that has words but no CJK
characters, so what is left can be translated rather than guessed at.

Run: python3 tools/check_comments_zh.py
"""
import io
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Lines that are code, not prose. A trailing comment is checked separately.
# 工具指令不算注释：它们必须保持原样，改了就不生效。
SKIP = re.compile(
    r'^\s*(#!|# -\*-|//\s*eslint-|//\s*istanbul|//\s*@ts-|'
    r'//\s*nolint|//\s*noqa)')
CJK = re.compile(r'[\u4e00-\u9fff]')
WORD = re.compile(r'[A-Za-z]{3,}')


def has_cjk(text):
    return bool(CJK.search(text))


# 这些形状说明一个三引号字符串里装的是代码，不是文档。
CODE_LINE = re.compile(
    r"(^|\s)(import\s|from\s+\w+\s+import|def\s|class\s|return\s|"
    r"except|try:|with\s|assert\s|\w+\s*=\s|\w+\.\w+\()")


def scan_python(path):
    out = []
    in_doc = False
    quote = ''
    guard = []
    doc_body = []
    for n, line in enumerate(io.open(path, encoding='utf-8'), 1):
        stripped = line.strip()
        if SKIP.match(line):
            continue
        # Docstrings: """ or ''' blocks.
        if in_doc:
            if quote in stripped:
                in_doc = False
                # 整块里只要有一行像代码，它就是数据而不是文档：
                # 一个装着 Python 源码的字符串既不是注释也不是 docstring，
                # 翻译它会改掉程序行为。探测脚本正是这种情形。
                if not any(CODE_LINE.search(g) for g in guard):
                    for ln, text in doc_body:
                        if WORD.search(text) and not has_cjk(text):
                            out.append((ln, text))
                guard = []
                doc_body = []
                continue
            doc_body.append((n, stripped))
            guard.append(stripped)
            continue
        m = re.search(r'("""|\'\'\')', stripped)
        if m:
            rest = stripped[m.end():]
            if m.group(1) in rest:
                if not CODE_LINE.search(rest):
                    if WORD.search(rest) and not has_cjk(rest):
                        out.append((n, stripped))
                continue
            in_doc = True
            quote = m.group(1)
            guard = [rest] if rest.strip() else []
            doc_body = [(n, rest)] if rest.strip() else []
            continue
        if stripped.startswith('#'):
            body = stripped.lstrip('#').strip()
            if WORD.search(body) and not has_cjk(body):
                out.append((n, stripped))
    return out


def scan_js(path):
    out = []
    in_block = False
    for n, line in enumerate(io.open(path, encoding='utf-8'), 1):
        stripped = line.strip()
        # 工具指令必须原样保留，不算注释。
        if SKIP.match(line):
            continue
        if in_block:
            if '*/' in stripped:
                in_block = False
                continue
            body = stripped.lstrip('*').strip()
            if WORD.search(body) and not has_cjk(body):
                out.append((n, stripped))
            continue
        if stripped.startswith('/*'):
            if '*/' in stripped[2:]:
                body = stripped[2:stripped.index('*/')]
                if WORD.search(body) and not has_cjk(body):
                    out.append((n, stripped))
                continue
            in_block = True
            body = stripped[2:].strip()
            if WORD.search(body) and not has_cjk(body):
                out.append((n, stripped))
            continue
        if stripped.startswith('//'):
            body = stripped.lstrip('/').strip()
            if WORD.search(body) and not has_cjk(body):
                out.append((n, stripped))
    return out


def main():
    total = 0
    for name, fn in (('launcher/python/classic/app.py', scan_python), ('launcher/python/thin/app.py', scan_python),
                     ('launcher/python/offline/app.py', scan_python),
                     ('launcher/node/classic/index.js', scan_js), ('launcher/node/thin/index.js', scan_js),
                     ('launcher/node/offline/index.js', scan_js)):
        path = os.path.join(ROOT, name)
        found = fn(path)
        total += len(found)
        print('%s: %d English comment line(s)' % (name, len(found)))
        for n, line in found:
            print('  %4d  %s' % (n, line[:96]))
    print('\n%d total' % total)
    return 0 if total == 0 else 1


sys.exit(main())
