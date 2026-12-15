#!/usr/bin/env python3
"""依赖钉版门禁（bug-hunt4 第14队）。

  * classic 启动器 requirements.txt：每行必须 == 精确钉版（部署面
    不带哈希——面板 Python/架构组合太多，哈希表覆盖不全会把部署
    装死）；CI 侧用 tools/requirements-classic-ci.txt 哈希锁安装，
    本门禁保证两份文件的版本逐项一致，CI 测的就是部署装的。
  * Node 启动器 package.json：依赖必须精确版本（无 ^~/范围/标签），
    且同目录 package-lock.json 存在、lockfileVersion>=2、每个直接
    依赖在锁里有 resolved+integrity、版本与 package.json 一致；
    传递依赖（koffi 的平台可选包）一并在锁里钉死完整性。
  * tools/requirements-ci.txt：每包 == 钉版且带 --hash。
  * lockfile 随行：launcher.yml 的 release job 发布的
    launcher-bundle 必须逐形态带上 package-lock.json（部署
    只上传启动器文件时锁随行，npm 不现场解析未钉传递依赖）；
    合影 publish_heying.js 随 pack 分发 thin lockfile 同查。
    随行清单删一行即红，不靠口头声明。

Run: python3 tools/check_dependency_pins.py
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def parse_requirements(text):
    """{包名小写: 版本}；非 == 钉版的行记进 bad。"""
    pins, bad = {}, []
    logical = text.replace("\\\n", " ")
    for line in logical.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"([A-Za-z0-9_.-]+)==([^\s;]+)(\s+--hash=\S+)*",
                         line)
        if not m:
            bad.append(line.split()[0])
            continue
        pins[m.group(1).lower()] = m.group(2)
    return pins, bad


def main():
    fails = []

    def check(label, ok, detail=""):
        print("%s  %-56s %s" % ("PASS" if ok else "FAIL", label, detail))
        if not ok:
            fails.append(label)

    classic, bad = parse_requirements(
        read("launcher/python/classic/requirements.txt"))
    check("classic requirements exact pins", bool(classic) and not bad,
          ",".join(bad))
    ci_classic, bad = parse_requirements(
        read("tools/requirements-classic-ci.txt"))
    check("classic CI requirements exact pins", not bad, ",".join(bad))
    for name, version in classic.items():
        check("classic CI lock matches %s" % name,
              ci_classic.get(name) == version,
              "%s vs %s" % (version, ci_classic.get(name)))
    hashed = read("tools/requirements-classic-ci.txt")
    for name in ci_classic:
        check("classic CI lock hashes %s" % name,
              bool(re.search(r"(?mi)^%s==.*--hash=sha256:" % re.escape(name),
                             hashed.replace("\\\n", " "))))
    ci, bad = parse_requirements(read("tools/requirements-ci.txt"))
    check("requirements-ci exact pins", bool(ci) and not bad, ",".join(bad))

    for form in ("classic", "thin", "offline"):
        rel = "launcher/node/%s" % form
        pkg = json.loads(read(rel + "/package.json"))
        deps = dict(pkg.get("dependencies") or {})
        deps.update(pkg.get("optionalDependencies") or {})
        exact = all(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+"
                                 r"([-+][0-9A-Za-z.-]+)?", v or "")
                    for v in deps.values())
        check("node %s deps exact versions" % form, exact,
              ",".join("%s@%s" % kv for kv in deps.items()))
        lock_path = os.path.join(ROOT, rel, "package-lock.json")
        if not os.path.isfile(lock_path):
            check("node %s package-lock.json exists" % form, False)
            continue
        lock = json.loads(read(rel + "/package-lock.json"))
        packages = lock.get("packages") or {}
        check("node %s lockfileVersion>=2" % form,
              int(lock.get("lockfileVersion") or 0) >= 2)
        for name, version in deps.items():
            entry = packages.get("node_modules/" + name) or {}
            check("node %s lock pins %s" % (form, name),
                  entry.get("version") == version
                  and bool(entry.get("integrity"))
                  and bool(entry.get("resolved")),
                  str(entry.get("version")))
        unpinned = [path for path, entry in packages.items()
                    if path and not entry.get("integrity")]
        check("node %s lock transitive integrity" % form, not unpinned,
              ",".join(unpinned[:3]))

    launcher_yml = read(".github/workflows/launcher.yml")
    check("launcher release bundle exists",
          "launcher-bundle.tar.gz" in launcher_yml)
    for form in ("classic", "thin", "offline"):
        check("node %s lockfile ships in launcher bundle" % form,
              "launcher/node/%s/package-lock.json" % form
              in launcher_yml)
    try:
        publish_js = read("tools/publish_heying.js")
    except OSError:
        publish_js = ""
    if publish_js:
        check("heying pack ships thin lockfile",
              "launcher/node/thin/package-lock.json" in publish_js)

    if fails:
        print("\n%d check(s) failed" % len(fails))
        return 1
    print("\nall dependency pin checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
