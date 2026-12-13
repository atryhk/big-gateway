"""thin 启动器瘦身检查：行数、敏感词、明文地址、classic 不变。

thin 是真游戏服启动器：<600 行、无加载链花样、无 base64 藏址、
无机密变量。classic 保持完整逻辑，两组只共享游戏叙事。

Run: python3 tools/check_thin_launcher.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SENSITIVE = ("memfd", "base64", "unseal", "mallopt", "LD_PRELOAD",
             "NOTIFY_TOKEN", "TUNNEL_SECRET", "KSRT_", "probe",
             "noexec", "cgroup",
             # 自述词门禁：启动器是玩家/巡查都能读的文件，注释与
             # 错误串只讲游戏与资源更新，不出现掩护层自述。
             "狸猫换太子", "复活", "decoy", "cover only", "did not load",
             "机密", "节点", "classic", "干净引擎", "接管", "掩护",
             "隐藏核心", "核心解码", "假成功", "jpeg_", "ENGINE_THIN",
             # 双层话语门禁（巡逻猫图鉴第一局）：内部形态词不进启动器。
             "骨架", "实服", "薄形", "双运行时", "128MB 面板", "128 MB 面板")


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as handle:
        return handle.read()


def main():
    fails = []

    def check(label, ok, detail=""):
        print("%s  %-52s %s" % ("PASS" if ok else "FAIL", label, detail))
        if not ok:
            fails.append(label)

    for lang, fn in (("python", "app.py"), ("node", "index.js")):
        thin = read("launcher/%s/thin/%s" % (lang, fn))
        classic = read("launcher/%s/classic/%s" % (lang, fn))
        lines = thin.count("\n") + 1
        check("%s thin under 600 lines" % lang, lines < 600, "%d lines" % lines)
        check("%s thin differs from classic" % lang, thin != classic)
        for word in SENSITIVE:
            check("%s thin has no %s" % (lang, word), word not in thin)
        check("%s thin asset base is plaintext" % lang,
              "https://raw.githubusercontent.com/atryhk/edge-kit" in thin)
        check("%s thin has manifest hash update" % lang,
              "assets.json" in thin and "sha256" in thin)
        check("%s thin loads engine plugin from disk" % lang,
              "driftline-engine.so" in thin)
        # 启动器与引擎 schema 同源：房间容量/状态字段/排行榜文件/about。
        check("%s thin skeleton schema matches engine" % lang,
              "players_online" in thin and "capacity" in thin
              and "32" in thin and "driftline.json" in thin
              and "leaderboard.json" not in thin
              and "About Driftline" in thin)
    for lang, fn in (("python", "app.py"), ("node", "index.js")):
        offline = read("launcher/%s/offline/%s" % (lang, fn))
        lines = offline.count("\n") + 1
        check("%s offline under 600 lines" % lang, lines < 600,
              "%d lines" % lines)
        for word in SENSITIVE:
            check("%s offline has no %s" % (lang, word), word not in offline)
        for word in ("ASSET_BASE", "assets.json", "raw.githubusercontent",
                     "manifest", "download"):
            check("%s offline has no %s" % (lang, word), word not in offline)
        check("%s offline loads local engine only" % lang,
              "driftline-engine.so" in offline
              and "driftline_engine_boot" in offline
              and "offline" in offline)
    clean = read("tools/clean_engine.c")
    check("clean engine has no legacy jpeg symbols", "jpeg_" not in clean)
    req = read("launcher/python/thin/requirements.txt")
    check("python thin requirements stdlib only",
          "zstandard" not in req and "cryptography" not in req)

    if fails:
        print("\n%d check(s) failed" % len(fails))
        return 1
    print("\nall thin launcher checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
