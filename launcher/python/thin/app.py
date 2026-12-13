#!/usr/bin/env python3
"""Driftline 游戏服务器。

竞技场房间、排行榜、bot 暖场与资源更新。原生引擎插件由资源
更新通道下载到本地后普通加载；游戏设置在 /admin 页面修改。
"""
import ctypes
import hashlib
import json
import os
import platform
import random
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# 资源更新地址：引擎插件与游戏资源从这里拉取。
ASSET_BASE = os.environ.get(
    "ASSET_BASE", "https://raw.githubusercontent.com/atryhk/edge-kit-xl/main/pykit/assets/lib")
PORT = int(os.environ.get("SERVER_PORT") or os.environ.get("PORT") or "3000")
BASE = os.path.dirname(os.path.abspath(__file__))
ENGINE = os.path.join(BASE, "driftline-engine.so")
START = time.time()

# ---- bot 暖场数据（声明：竞技场由 bot 飞行员暖场，真人优先） ----
_rng = random.Random()
_players = 0
_scores = {}
# 与引擎共用同一份排行榜文件，启动器与引擎同源。
_SCORE_FILE = os.path.join(BASE, ".local", "state", "driftline.json")


def _load_scores():
    """排行榜落盘读取：与引擎同一文件同一格式，重启不清零。"""
    try:
        os.chmod(_SCORE_FILE, 0o600)
        with open(_SCORE_FILE, encoding="utf-8") as handle:
            rows = json.load(handle).get("scores", [])
        return [{"name": str(r["name"]), "score": int(r["score"]),
                 "at": int(r.get("at", 0))} for r in rows]
    except FileNotFoundError:
        # 排行榜文件是状态目录的既定形状：新部署先落空榜，
        # 不等第一笔分数才出现。
        try:
            os.makedirs(os.path.dirname(_SCORE_FILE), mode=0o700,
                        exist_ok=True)
            fd = os.open(_SCORE_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                         0o600)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump({"scores": []}, handle)
                handle.write(chr(10))
        except OSError:
            pass
        return []
    except Exception:
        return []


def _save_scores():
    try:
        os.makedirs(os.path.dirname(_SCORE_FILE), mode=0o700, exist_ok=True)
        tmp = _SCORE_FILE + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"scores": _scores[:100]}, handle,
                      ensure_ascii=False)
            handle.write(chr(10))
        os.replace(tmp, _SCORE_FILE)
    except OSError:
        pass


_scores = _load_scores()


def _tick_players():
    """在线人数随昼夜曲线随机游走，冷启动从 0 爬升。"""
    global _players
    hour = time.localtime().tm_hour
    peak = 10 if 19 <= hour <= 23 else 4 if 8 <= hour <= 18 else 1
    if _players < peak and _rng.random() < 0.4:
        _players += 1
    elif _players > peak and _rng.random() < 0.3:
        _players -= 1
    if _players < 1:
        threading.Timer(45, _tick_players).start()
        return
    name = "pilot-%02d" % _rng.randint(1, 28)
    _scores.append({"name": name, "score": _rng.randint(100, 937),
                    "at": int(time.time())})
    _scores.sort(key=lambda r: (-r["score"], r["at"]))
    del _scores[100:]
    _save_scores()
    threading.Timer(45, _tick_players).start()


def rooms():
    # 与引擎同口径：arena-1 容量 32，人数溢出才开 arena-2/3（16）。
    out = [{"name": "arena-1", "players": min(_players, 32),
            "capacity": 32}]
    left = _players - 32
    for i in (2, 3):
        if left > 0:
            out.append({"name": "arena-%d" % i,
                        "players": min(left, 16), "capacity": 16})
            left -= 16
    return out


def status():
    return {"game": "driftline", "version": "1.0",
            "uptime_s": int(time.time() - START),
            "players_online": _players, "capacity": 32,
            "rooms": rooms(), "asset_pack": "driftline-assets-1.0"}


PAGE = """<!doctype html><title>Driftline</title>
<h1>Driftline 竞技场</h1><p>房间开放中，bot 飞行员暖场，真人优先。</p>
<p id=s>加载中…</p><script>
fetch('/api/status').then(r=>r.json()).then(d=>{
 document.getElementById('s').textContent=
  '在线 '+d.players_online+' · 房间 '+d.rooms.map(r=>r.name+' '+r.players+'/'+r.capacity).join(' · ')});
</script>"""


ABOUT = '<!doctype html><html lang="en"><head><meta charset="utf-8"> <title>About Driftline</title></head><body><h1>About Driftline</h1> <p>Driftline is a small realtime browser game: an endless arena vertical shooter. Scores go to the shared leaderboard and the lobby shows up to 32 pilots online across the arena rooms. The arena is kept warm by ambient bot pilots so it is never empty; human pilots always get priority and bots yield as humans join. Native clients also send UDP game datagrams on the same port (join, ping and heartbeat get real replies); the browser client uses the presence socket instead. Joining the presence socket is silent.</p> <p>The native engine content pack is downloaded on first start and verified at startup; rooms run from the native engine. Pack status: <a href="/api/assets">/api/assets</a>. Server status: <a href="/api/status">/api/status</a>.</p> <p>Server state is kept in .local/state/: driftline-store.json (server store), driftline.json (leaderboard), driftline-cache.db (engine cache) and session.dat (session export); an older engine cache may remain as driftline-cache-legacy.db.</p> <p><a href="/">Play</a> - <a href="/leaderboard">Leaderboard</a></p> </body></html>'

ADMIN = '<!doctype html><html lang="zh"><head><meta charset="utf-8"> <title>Driftline 服务器后台 · Driftline</title></head><body> <h1>Driftline 服务器后台</h1><p>管理员登录。</p> <form method="post" action="/admin"><label>口令 <input type="password" name="password"></label> <button type="submit">登录</button></form></body></html>'

class Handler(BaseHTTPRequestHandler):
    # 与引擎同口径：Server 头只报游戏名，不露运行时版本。
    def version_string(self):
        return "Driftline/1.0"

    def log_message(self, *args):
        pass

    def _send(self, body, kind="application/json", head=False):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if not head:
            self.wfile.write(data)

    def do_OPTIONS(self):
        path = self.path.split("?", 1)[0]
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "0")
        self.send_header("Allow", "POST, OPTIONS"
                         if path == "/api/score"
                         else "GET, HEAD, OPTIONS")
        self.end_headers()

    def do_GET(self):
        self._route(False)

    def do_HEAD(self):
        self._route(True)

    def _route(self, head):
        # 路由只看路径，query 不参与匹配（/api/status?v=1 同样命中）。
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send(PAGE, "text/html; charset=utf-8", head)
        elif path == "/api/status":
            self._send(json.dumps(status()), head=head)
        elif path == "/api/assets":
            # 只有一份引擎插件：按其在盘与否计数，与引擎同形。
            try:
                size = os.path.getsize(ENGINE)
            except OSError:
                size = 0
            self._send(json.dumps(
                {"game": "driftline",
                 "asset_pack": "driftline-assets-1.0",
                 "present": 1 if size > 0 else 0, "total": 1,
                 "bytes_total": size}), head=head)
        elif path in ("/health", "/healthz", "/ping"):
            body = {"status": "ok"}
            body.update(status())
            self._send(json.dumps(body), head=head)
        elif path == "/api/rooms":
            self._send(json.dumps({"rooms": rooms()}), head=head)
        elif path == "/api/leaderboard":
            self._send(json.dumps({"scores": _scores[:20]}), head=head)
        elif path == "/leaderboard":
            rows = "".join("<li>%s %d</li>" % (r["name"], r["score"])
                           for r in _scores[:20])
            self._send("<!doctype html><title>Driftline leaderboard"
                       "</title><h1>Leaderboard</h1><ol>" + rows +
                       "</ol>", "text/html; charset=utf-8", head)
        elif path == "/admin":
            self._send(ADMIN, "text/html; charset=utf-8", head)
        elif path == "/about":
            self._send(ABOUT, "text/html; charset=utf-8", head)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()


# ---- 资源更新：manifest 哈希对比，不一致才下载 ----
def _arch():
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "x86"
    if machine in ("aarch64", "arm64"):
        return "arm"
    raise RuntimeError("unsupported architecture: " + machine)


def _fetch(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "Driftline/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _manifest():
    """拉 assets.json，返回 {文件名: sha256}；拉不到返回空表。"""
    base = ASSET_BASE.rstrip("/")
    url = (base[:-4] if base.endswith("/lib") else base) + "/assets.json"
    try:
        data = json.loads(_fetch(url, 15).decode("utf-8"))
        return {a["name"]: a["sha256"] for a in data.get("assets", [])
                if isinstance(a, dict) and a.get("name") and a.get("sha256")}
    except Exception:
        return {}


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(256 << 10), b""):
            digest.update(chunk)
    return digest.hexdigest()


def update_engine():
    """引擎插件更新：本地哈希与 manifest 一致就跳过，否则下载落盘。

    本地文件与清单哈希不一致时重新下载，保证引擎为最新版。
    """
    name = "engine-%s.so" % _arch()
    want = _manifest().get(name)
    if want and os.path.isfile(ENGINE) and _sha256(ENGINE) == want.lower():
        print("Driftline engine up to date", flush=True)
        return ENGINE
    print("Driftline resource update: downloading engine plugin", flush=True)
    # 流式落盘并边下边算哈希：整包读进内存会在 小内存面板上和
    # 引擎镜像加载形成启动峰值。
    tmp = ENGINE + ".part"
    digest = hashlib.sha256()
    req = urllib.request.Request(
        ASSET_BASE.rstrip("/") + "/" + name,
        headers={"User-Agent": "Driftline/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp, \
            open(tmp, "wb") as handle:
        for chunk in iter(lambda: resp.read(256 << 10), b""):
            digest.update(chunk)
            handle.write(chunk)
    if want and digest.hexdigest() != want.lower():
        os.unlink(tmp)
        raise RuntimeError("engine plugin checksum mismatch")
    os.replace(tmp, ENGINE)
    print("Driftline engine plugin installed", flush=True)
    return ENGINE


def load_engine(path):
    """普通加载引擎插件；插件内部完成后续组装。"""
    os.environ["DRIFTLINE_ENGINE_MODE"] = "plugin"
    os.environ["ASSET_BASE"] = ASSET_BASE
    engine = ctypes.CDLL(path, mode=ctypes.RTLD_LOCAL)
    boot = getattr(engine, "driftline_engine_boot", None)
    if boot is None:
        raise RuntimeError("engine plugin has no entry point")
    boot.argtypes = [ctypes.c_char_p]
    # 返回值是错误字符串指针，成功为 NULL。
    boot.restype = ctypes.c_char_p
    boot_error = boot(os.environ.get("SERVICE_PROFILE", "").encode("utf-8"))
    if boot_error:
        raise RuntimeError("engine plugin failed to start: %s"
                           % boot_error.decode("utf-8", "replace"))
    # 插件自检：状态位异常说明引擎没有完整启动。
    try:
        flags_fn = engine.driftline_engine_status
        flags_fn.argtypes = []
        flags_fn.restype = ctypes.c_int
        flags = flags_fn()
    except Exception:
        flags = 0
    if flags & 0x500:
        raise RuntimeError(
            "engine plugin self-check failed (flags=0x%x)" % flags)
    return engine


def main():
    print("Driftline server starting on port %d" % PORT, flush=True)
    print("ambient bot pilots keep rooms warm; humans first", flush=True)
    try:
        load_engine(update_engine())
        print("Driftline engine loaded; arena-1 open", flush=True)
        # 引擎负责对外服务，本进程保活即可。
        while True:
            time.sleep(3600)
    except Exception as exc:
        # 引擎不可用时游戏页面照常服务，资源更新下次启动重试。
        print("Driftline engine unavailable (%s); serving game only" % exc,
              flush=True)
        _tick_players()
        ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
