"""双版本启动器一致性：留包版与不留包版只差开关和头注释。

不留包版（launcher/python/lite/app.py、launcher/node/lite/index.js）
是留包版的复制，只翻
_CLEAR_PACK_CACHE / CLEAR_PACK_CACHE 一行。两份文件靠人肉同步
必然长歪：修了留包版的 bug、忘了不留包版，部署 lite 的人就
吃旧 bug。这条检查把差异锁死在开关加两行头注释，任何其他
差异都失败，逼着改动两边一起改（或重新复制）。

同时确认清理逻辑的形状：开关默认值对、清包函数和调用点在、
日志措辞是普通资源清理叙事、不带敏感词。

Run: python3 tools/check_lite_launcher.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as handle:
        return handle.read()


def normalized(text, flag_off, flag_on, header_lines):
    """把 lite 归一化回 base 的样子：去掉头注释、开关翻回关。"""
    lines = text.splitlines(True)
    if lines[:len(header_lines)] == header_lines:
        lines = lines[len(header_lines):]
    return "".join(lines).replace(flag_on, flag_off, 1)


def main():
    fails = []

    def check(label, ok, detail=""):
        print("%s  %-52s %s" % ("PASS" if ok else "FAIL", label, detail))
        if not ok:
            fails.append(label)

    py_base = read("launcher/python/keep/app.py")
    py_lite = read("launcher/python/lite/app.py")
    js_base = read("launcher/node/keep/index.js")
    js_lite = read("launcher/node/lite/index.js")

    check("python keep-pack flag off",
          py_base.count("_CLEAR_PACK_CACHE = False") == 1)
    check("python lite flag on",
          py_lite.count("_CLEAR_PACK_CACHE = True") == 1)
    check("node keep-pack flag off",
          js_base.count("const CLEAR_PACK_CACHE = false;") == 1)
    check("node lite flag on",
          js_lite.count("const CLEAR_PACK_CACHE = true;") == 1)

    py_header = [
        "# 不留包版启动器：资源包加载成功后删掉本地包文件，只留状态文件，\n",
        "# 重启时重新下载。部署方式与留包版相同，上传本文件加 requirements.txt。\n",
    ]
    check("python lite differs only by header+flag",
          normalized(py_lite, "_CLEAR_PACK_CACHE = False",
                     "_CLEAR_PACK_CACHE = True", py_header) == py_base)
    js_header = [
        "// 不留包版启动器：资源包加载成功后删掉本地包文件，只留状态文件，\n",
        "// 重启时重新下载。部署方式与留包版相同，上传本文件加 package.json。\n",
    ]
    check("node lite differs only by header+flag",
          normalized(js_lite, "const CLEAR_PACK_CACHE = false;",
                     "const CLEAR_PACK_CACHE = true;", js_header) == js_base)

    for label, text, needles in (
        ("python", py_base, ("def _clear_pack(name):",
                             "def _clear_pack_after_health(name):",
                             "_clear_pack_after_health(cache_name)",
                             "_clear_pack(fetch_name)")),
        ("node", js_base, ("function clearPack(name) {",
                           "function clearPackAfterHealth(name) {",
                           "clearPackAfterHealth(cacheName);",
                           "clearPack(fetchName);")),
    ):
        for needle in needles:
            check("%s has %s" % (label, needle), needle in text)

    # 清理日志是普通资源叙事：不许出现密封/模块/隧道等敏感词。
    for label, text in (("python", py_base), ("node", js_base)):
        for line in text.splitlines():
            if "asset pack" in line and ("print" in line or "console" in line
                                         or "Driftline" in line):
                bad = [w for w in ("sealed", "module", "tunnel", "proxy",
                                   "vmess", "vless", "hysteria")
                       if w in line.lower()]
                check("%s pack log wording plain" % label, not bad,
                      line.strip()[:72])

    if fails:
        print("\n%d check(s) failed" % len(fails))
        return 1
    print("\nall lite launcher checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
