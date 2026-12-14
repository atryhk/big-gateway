"""The constants at the top of the launcher drive the tunnel.

Editing TUNNEL_ENABLE / TUNNEL_SECRET / PUBLIC_HOST / OFFLINE_MODE in the file
has to work without any panel variable, and an environment variable of the same
name has to still win -- a panel that exports one is the other half of the same
feature.

Run: python3 tools/check_tunnel_default.py
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "launcher", "python", "classic"))

spec = importlib.util.spec_from_file_location(
    "applauncher", os.path.join(ROOT, "launcher", "python", "classic", "app.py"))
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)

KEYS = ("TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST", "ARGO_DOMAIN",
        "OFFLINE_MODE", "DISABLE_ARGO", "TUNNEL_MODE", "LINK_MODE",
        "PYKIT_NO_EGRESS")

fails = []


def check(name, cond, detail=""):
    if cond:
        print("PASS  %-56s %s" % (name, detail))
    else:
        print("FAIL  %-56s %s" % (name, detail))
        fails.append(name)


def clear_env():
    for k in KEYS:
        os.environ.pop(k, None)


def set_file(*, enable="", secret="", host="", offline=""):
    """Simulate editing the constants at the top of the launcher."""
    app.TUNNEL_ENABLE = enable
    app.TUNNEL_SECRET = secret
    app.PUBLIC_HOST = host
    app.OFFLINE_MODE = offline
    app._SETTINGS_DEFAULTS = (
        ("TUNNEL_ENABLE", enable),
        ("TUNNEL_SECRET", secret),
        ("PUBLIC_HOST", host),
        ("OFFLINE_MODE", offline),
    )


# (label, file constants, env, want_tunnel, want_no_egress)
CASES = [
    ("nothing set anywhere", {}, {}, False, True),
    ("file: TUNNEL_ENABLE=1", {"enable": "1"}, {}, True, False),
    ("file: TUNNEL_SECRET", {"secret": "tok"}, {}, True, False),
    ("file: PUBLIC_HOST", {"host": "a.example"}, {}, True, False),
    ("file: OFFLINE_MODE wins",
     {"enable": "1", "offline": "true"}, {}, False, True),
    ("env beats file (off)", {"enable": "1"}, {"TUNNEL_ENABLE": "0"}, False, True),
    ("env beats file (on)", {}, {"TUNNEL_ENABLE": "1"}, True, False),
    ("env secret beats empty file", {}, {"TUNNEL_SECRET": "tok"}, True, False),
    # LINK_MODE 已经删掉了。它还留在环境里的时候必须完全不起作用：
    # 设成 off 也不能压掉 TUNNEL_ENABLE=1，否则一个老部署升级后隧道会莫名消失。
    ("LINK_MODE=off 被忽略", {"enable": "1"}, {"LINK_MODE": "off"}, True, False),
    ("LINK_MODE=on 被忽略", {}, {"LINK_MODE": "on"}, False, True),
    # 硬显式关拼写全认：DISABLE_ARGO 与 OFFLINE_MODE 同权。
    ("env DISABLE_ARGO wins", {"enable": "1"}, {"DISABLE_ARGO": "1"}, False, True),
    ("env TUNNEL_MODE=off wins", {"enable": "1"}, {"TUNNEL_MODE": "off"}, False, True),
    ("env TUNNEL_MODE=quick no veto", {"enable": "1"}, {"TUNNEL_MODE": "quick"}, True, False),
]


def main():
    for label, file_cfg, env_cfg, want_tunnel, want_no_egress in CASES:
        clear_env()
        set_file(**file_cfg)
        for k, v in env_cfg.items():
            os.environ[k] = v
        app.apply_defaults()

        got_tunnel = app.tunnel_requested()
        got_no_egress = app.no_egress()
        check("%s -> tunnel=%s" % (label, want_tunnel),
              got_tunnel is want_tunnel, "got %s" % got_tunnel)
        check("%s -> no_egress=%s" % (label, want_no_egress),
              got_no_egress is want_no_egress, "got %s" % got_no_egress)

    # apply_defaults must not overwrite a variable the environment already set.
    clear_env()
    set_file(enable="1")
    os.environ["TUNNEL_ENABLE"] = "0"
    app.apply_defaults()
    check("apply_defaults leaves an existing variable alone",
          os.environ["TUNNEL_ENABLE"] == "0", os.environ["TUNNEL_ENABLE"])

    # And it must put the file value where the core can see it.
    clear_env()
    set_file(secret="tok-from-file")
    app.apply_defaults()
    check("apply_defaults publishes the file value",
          os.environ.get("TUNNEL_SECRET") == "tok-from-file",
          os.environ.get("TUNNEL_SECRET", "<absent>"))

    # watcher on 路径必经 hardOff 门（静态断言，防只堵初始决策）。
    src = open(os.path.join(ROOT, "launcher", "python", "classic",
                            "app.py"), encoding="utf-8").read()
    watcher = src[src.index("def relay_want_watcher"):]
    check("watcher on gated by _tunnel_hard_off",
          "_tunnel_hard_off()" in watcher.split("start_connector")[0])
    check("hard off covers DISABLE_ARGO",
          '"DISABLE_ARGO"' in src and "_tunnel_mode_off" in src)

    clear_env()
    set_file()
    print("\n%d failed" % len(fails))
    return 0 if not fails else 1


sys.exit(main())
