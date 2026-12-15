#!/usr/bin/env python3
"""Driftline 游戏服务器（离线版）。

竞技场房间、排行榜与 bot 暖场。原生引擎文件随服务器文件一同
部署，启动时普通加载本地 driftline-engine.so，不联网拉取任何
内容；游戏设置在 /admin 页面修改。
"""
import ctypes
import html
import json
import os
import platform
import random
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("SERVER_PORT") or os.environ.get("PORT") or "3000")
BASE = os.path.dirname(os.path.abspath(__file__))
ENGINE = os.path.join(BASE, "driftline-engine.so")
START = time.time()

# ---- bot 暖场数据（声明：竞技场由 bot 飞行员暖场，真人优先） ----
_rng = random.Random()
_players = 0
_scores = {}
# 排行榜文件与引擎共用同一份，格式一致。
_SCORE_FILE = os.path.join(BASE, ".local", "state", "driftline.json")


def _sanitize_name(raw):
    """排行榜名字清洗与引擎同口径：去控制字符、trim、截 24 字、空 pilot。"""
    cleaned = "".join(ch for ch in raw
                      if ord(ch) >= 0x20 and not 0x7f <= ord(ch) <= 0x9f)
    cleaned = cleaned.strip()[:24].strip()
    return cleaned or "pilot"


_score_hits = {}
_score_lock = threading.Lock()


def _score_allowed(key):
    """收分限速与引擎同口径：每客户端 60 秒滑动窗口最多 6 次。"""
    now = time.time()
    with _score_lock:
        hits = [t for t in _score_hits.get(key, []) if now - t < 60]
        if len(hits) >= 6:
            _score_hits[key] = hits
            return False
        hits.append(now)
        _score_hits[key] = hits
        if len(_score_hits) > 4096:
            for stale in [k for k, v in _score_hits.items()
                          if not v or now - v[-1] >= 60]:
                del _score_hits[stale]
        return True


def _load_scores():
    """排行榜落盘读取：与引擎同一文件同一格式，重启不清零。"""
    try:
        os.chmod(_SCORE_FILE, 0o600)
        with open(_SCORE_FILE, encoding="utf-8") as handle:
            rows = json.load(handle).get("scores", [])
        return [{"name": _sanitize_name(str(r["name"])), "score": int(r["score"]),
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
    if _engine_live[0]:
        return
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
# 引擎运行后兜底面绝不再写共享排行榜：本进程的 _scores 是启动前
# 快照，继续 tick 落盘会每 45 秒覆盖引擎写入的真人分（P0-4）。
_engine_live = [False]


def _tick_players():
    """在线人数随昼夜曲线随机游走，冷启动从 0 爬升。"""
    global _players
    if _engine_live[0]:
        threading.Timer(45, _tick_players).start()
        return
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
    # 房间容量划分大厅总容量（16+8+8=32），两处数字永不打架。
    out, left = [], _players
    for i, capacity in enumerate((16, 8, 8), 1):
        n = min(left, capacity)
        if i == 1 or n > 0:
            out.append({"name": "arena-%d" % i, "players": n,
                        "capacity": capacity})
        left -= n
    return out


def status():
    return {"game": "driftline", "version": "1.0",
            "uptime_s": int(time.time() - START),
            "players_online": _players, "capacity": 32,
            "rooms": rooms(), "asset_pack": "driftline-assets-1.0"}



# ---- 真游戏资产：落盘且被首页真实引用（总量远低于 2MB 上限）----
GAME_CSS = ("body{font-family:system-ui,sans-serif;background:#0b1020;"
            "color:#e8ecf8;margin:2rem}h1{letter-spacing:.05em}"
            "a{color:#8fd0ff}li{margin:.2rem 0}")
GAME_JS = ("fetch('/api/status').then(r=>r.json()).then(d=>{"
           "document.getElementById('s').textContent='Online '"
           "+d.players_online+' - '+d.rooms.map(r=>r.name+' '"
           "+r.players+'/'+r.capacity).join(' - ')});"
           "fetch('/api/leaderboard').then(r=>r.json()).then(d=>{"
           "document.getElementById('board').textContent=d.scores.slice(0,10)"
           ".map(s=>s.name+' '+s.score).join(' - ')});")
ARENA_JSON = '{"rooms":[{"name":"arena-1","capacity":16},' \
             '{"name":"arena-2","capacity":8},' \
             '{"name":"arena-3","capacity":8}]}'
def _favicon_ico():
    # 与引擎同字节的 32x32 ICO（一张脸一种图标格式）。
    out = bytearray(22 + 40 + 32 * 32 * 4)
    out[2] = 1; out[4] = 1; out[6] = 32; out[7] = 32
    out[10:12] = (1).to_bytes(2, "little"); out[12:14] = (32).to_bytes(2, "little")
    out[14:18] = (40 + 4096).to_bytes(4, "little"); out[18:22] = (22).to_bytes(4, "little")
    out[22:26] = (40).to_bytes(4, "little"); out[26:30] = (32).to_bytes(4, "little")
    out[30:34] = (64).to_bytes(4, "little"); out[34:36] = (1).to_bytes(2, "little")
    out[36:38] = (32).to_bytes(2, "little"); out[42:46] = (4096).to_bytes(4, "little")
    for y in range(32):
        for x in range(32):
            i = 62 + ((31 - y) * 32 + x) * 4
            corner = (x < 4 or x > 27) and (y < 4 or y > 27)
            dx, dy = x - 15, y - 15
            ring = 90 <= dx * dx + dy * dy <= 150
            plane = 8 <= y <= 23 and 15 - (y - 8) // 2 <= x <= 16 + (y - 8) // 2
            out[i:i + 4] = (bytes((0, 0, 0, 0)) if corner else
                            bytes((247, 238, 232, 255)) if plane else
                            bytes((94, 215, 255, 255)) if ring else
                            bytes((58, 35, 22, 255)))
    return bytes(out)
FAVICON = _favicon_ico()
NOT_FOUND = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
             "<title>404 - Driftline</title>"
             "<link rel=\"stylesheet\" href=\"/assets/game.css\"></head>"
             "<body><h1>404 - page not found</h1>"
             "<p>The arena you asked for is not here.</p>"
             "<p><a href=\"/\">Play</a> - "
             "<a href=\"/leaderboard\">Leaderboard</a></p></body></html>")
def _ensure_assets():
    """资产真落盘：缺失才写，运营方改过的不覆盖。"""
    try:
        folder = os.path.join(BASE, "assets")
        os.makedirs(folder, exist_ok=True)
        for name, body in (("game.css", GAME_CSS), ("game.js", GAME_JS),
                           ("arena.json", ARENA_JSON),
                           ("favicon.ico", FAVICON)):
            path = os.path.join(folder, name)
            if not os.path.isfile(path):
                mode = "wb" if isinstance(body, bytes) else "w"
                with open(path, mode) as handle:
                    handle.write(body)
    except OSError:
        pass

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Driftline</title><link rel="stylesheet" href="/assets/game.css">
<link rel="icon" href="/favicon.ico"></head><body>
<h1>Driftline arena</h1>
<p>Rooms are open. Ambient bot pilots keep the arena warm; human pilots
always get priority and bots yield as humans join.</p>
<p id=s>Loading...</p>
<h2>Leaderboard</h2><ol id=board></ol>
<p><a href="/leaderboard">Leaderboard</a> - <a href="/spectate">Spectate</a> -
<a href="/media">Media</a> - <a href="/gallery">Gallery</a> -
<a href="/about">About</a> -
<a href="/admin">Admin</a></p>
<script src="/assets/game.js"></script></body></html>"""


ABOUT = '<!doctype html><html lang="en"><head><meta charset="utf-8"> <title>About Driftline</title></head><body><h1>About Driftline</h1> <p>Driftline is a small realtime browser game: an endless arena vertical shooter. Scores go to the local leaderboard and the lobby shows who is around on this small private server. The arena is kept warm by ambient bot pilots so it is not empty; human pilots always get priority and bots yield as humans join. The lobby count includes ambient bot pilots. Game clients can also send UDP game datagrams on the same port (join, ping and heartbeat get real replies); the browser client uses the presence socket instead. Joining the presence socket is silent.</p> <p>The native engine ships with the server files and runs locally; rooms run from the native engine. Server status: <a href="/api/status">/api/status</a>.</p> <p>Server state is kept in .local/state/: driftline-store.json (server store, with a driftline-store.json.bak backup), driftline.json (leaderboard), driftline-cache.db (engine cache) and session.dat (session export); an older engine cache may remain as driftline-cache-legacy.db. Administrator settings are kept in driftline-settings.dat in the server directory, with a driftline-settings.dat.bak backup. Damaged copies may be kept aside as .bad-<time> files.</p> <p><a href="/">Play</a> - <a href="/leaderboard">Leaderboard</a></p> </body></html>'

ADMIN = ('<!doctype html><html lang="en"><head><meta charset="utf-8"> '
         '<title>Driftline Admin</title></head><body>'
         '<h1>Driftline Admin</h1>'
         '<form method="post" action="/admin/login">'
         '<label>Password <input type="password" name="password" '
         'autocomplete="current-password"></label> '
         '<button type="submit">Sign in</button></form>'
         '</body></html>')

# 降级面同样门外可见：观战报本服真实 status/榜单，媒体面只说
# 库是什么（站长台与播放由引擎服务，降级期不冒充可用）。
SPECTATE_PAGE = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<title>Driftline spectate</title>"
    "<link rel=\"stylesheet\" href=\"/assets/game.css\"></head><body>"
    "<h1>Driftline spectate</h1><p id=s>Loading...</p>"
    "<ol id=board></ol><p><a href=\"/\">Play</a> - "
    "<a href=\"/leaderboard\">Leaderboard</a> - "
    "<a href=\"/media\">Media</a></p><script>"
    "function poll(){fetch('/api/spectate').then(r=>r.json()).then(d=>{"
    "document.getElementById('s').textContent='Online '+d.players_online+"
    "' - '+d.rooms.map(r=>r.name+' '+r.players+'/'+r.capacity).join(' - ');"
    "document.getElementById('board').textContent="
    "d.top.scores.map(s=>s.name+' '+s.score).join(' - ')}).catch(()=>{})}"
    "poll();setInterval(poll,3000)</script></body></html>")
MEDIA_PAGE = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<title>Media library</title>"
    "<link rel=\"stylesheet\" href=\"/assets/game.css\"></head><body>"
    "<h1>Media library</h1>"
    "<p>A small private media library for the server owner. "
    "Direct fetch, no transcoding, no cache library; playback "
    "links are signed and shared by the owner.</p>"
    "<p><a href=\"/\">Play</a> - <a href=\"/spectate\">Spectate</a> - "
    "<a href=\"/leaderboard\">Leaderboard</a></p></body></html>")
def _spectate():
    body = status()
    body["top"] = {"scores": _scores[:10]}
    body["at"] = body["uptime_s"]
    return body


# 图库：竞技场场景与壁纸，代码现场绘制为真 PNG
# （与引擎面同一图库，字节如实计数）。
GALLERY_ITEMS = [
    ("arena-dawn", "Arena dawn patrol", "scene", 480, 640, 11),
    ("falcon-run", "Falcon run", "scene", 480, 640, 23),
    ("wraith-drift", "Wraith drift", "scene", 480, 640, 37),
    ("titan-wall", "Titan wall", "scene", 480, 640, 41),
    ("capital-approach", "Capital ship approach", "scene", 480, 640, 53),
    ("bomb-away", "Bomb away", "scene", 480, 640, 67),
    ("wallpaper-nebula", "Nebula wallpaper", "wallpaper", 960, 540, 71),
    ("wallpaper-formation", "Formation wallpaper", "wallpaper", 960, 540, 83),
    ("wallpaper-capital", "Capital wallpaper", "wallpaper", 960, 540, 97),
    ("wallpaper-asteroids", "Asteroid field wallpaper", "wallpaper",
     960, 540, 103),
    ("wallpaper-dusk", "Dusk patrol wallpaper", "wallpaper", 960, 540, 113),
    ("wallpaper-victory", "Victory lap wallpaper", "wallpaper", 960, 540, 127),
]
_gallery_cache = {}
def _gallery_png(item):
    slug, _title, _kind, w, h, seed = item
    if slug in _gallery_cache:
        return _gallery_cache[slug]
    import struct, zlib
    s = (seed * 2654435761 + 97) & 0xFFFFFFFF
    def rnd(n):
        nonlocal s
        s ^= (s << 13) & 0xFFFFFFFF; s ^= s >> 17
        s ^= (s << 5) & 0xFFFFFFFF; s &= 0xFFFFFFFF
        return s % n
    rows = []
    stars = {(rnd(w), rnd(h)) for _ in range(w * h // 900)}
    for y in range(h):
        row = bytearray(b"\x00")
        r = 10 + y * 14 // h; g = 18 + y * 46 // h; b = 38 + y * 72 // h
        for x in range(w):
            if (x, y) in stars:
                row += bytes((220, 230, 255))
            elif abs(x - w // 2) + abs(y - h * 4 // 5) < w // 14:
                row += bytes((232, 238, 247))
            elif abs(x - w // 2) < 3 and h // 2 < y < h * 4 // 5 - 30:
                row += bytes((255, 240, 170))
            else:
                row += bytes((r, g, b))
        rows.append(bytes(row))
    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(b"".join(rows), 6))
           + chunk(b"IEND", b""))
    _gallery_cache[slug] = png
    return png
def _gallery_page(page):
    pages = (len(GALLERY_ITEMS) + 5) // 6
    page = min(max(page, 1), pages)
    total = sum(len(_gallery_png(it)) for it in GALLERY_ITEMS)
    out = ["<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
           "<title>Driftline gallery</title>"
           "<link rel=\"stylesheet\" href=\"/assets/game.css\"></head><body>"
           "<h1>Driftline gallery</h1>"
           "<p>Arena scenes and wallpapers drawn by the server. "
           "Click a picture for the original, or download it.</p>"
           "<p>%d pictures, %d bytes in total. Page %d of %d.</p>"
           % (len(GALLERY_ITEMS), total, page, pages)]
    for it in GALLERY_ITEMS[(page - 1) * 6:page * 6]:
        out.append(
            "<figure><a href=\"/gallery/img/%s.png\">"
            "<img src=\"/gallery/img/%s.png\" alt=\"%s\" width=\"240\"></a>"
            "<figcaption>%s (%s, %dx%d, %d bytes) - "
            "<a href=\"/gallery/download/%s.png\">Download original</a>"
            "</figcaption></figure>"
            % (it[0], it[0], it[1], it[1], it[2], it[3], it[4],
               len(_gallery_png(it)), it[0]))
    out.append("<p>" + " ".join(
        "<a href=\"/gallery?page=%d\">%d</a>" % (p, p)
        for p in range(1, pages + 1)) + "</p>"
        "<p><a href=\"/\">Play</a> - <a href=\"/spectate\">Spectate</a> - "
        "<a href=\"/media\">Media</a> - "
        "<a href=\"/leaderboard\">Leaderboard</a></p></body></html>")
    return "".join(out)
def _gallery_find(slug):
    for it in GALLERY_ITEMS:
        if it[0] == slug:
            return it
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, kind="application/json"):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        # 兜底服同样收分：与引擎同一排行榜文件同一格式。
        if self.path.split("?", 1)[0] != "/api/score":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 4096)
            data = json.loads(self.rfile.read(length) or b"{}")
            name = _sanitize_name(str(data["name"]))
            score = int(data["score"])
            if not 0 <= score <= 10000000:
                raise ValueError
        except Exception:
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if not _score_allowed(self.client_address[0]):
            self.send_response(429)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        _scores.append({"name": name, "score": score,
                        "at": int(time.time())})
        _scores.sort(key=lambda r: (-r["score"], r["at"]))
        del _scores[100:]
        _save_scores()
        body = b'{"ok":true}'
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(PAGE, "text/html; charset=utf-8")
        elif self.path == "/api/status":
            self._send(json.dumps(status()))
        elif self.path in ("/health", "/healthz", "/ping"):
            body = {"status": "degraded"}
            body.update(status())
            self._send(json.dumps(body))
        elif self.path == "/api/rooms":
            self._send(json.dumps({"rooms": rooms()}))
        elif self.path == "/api/leaderboard":
            self._send(json.dumps({"scores": _scores[:20]}))
        elif self.path == "/leaderboard":
            rows = "".join("<li>%s %d</li>" % (html.escape(r["name"], quote=True), r["score"])
                           for r in _scores[:20])
            self._send("<!doctype html><title>Driftline leaderboard"
                       "</title><h1>Leaderboard</h1><ol>" + rows +
                       "</ol>", "text/html; charset=utf-8")
        elif self.path == "/robots.txt":
            self._send("User-agent: *\nDisallow: /api/\n", "text/plain; charset=utf-8")
        elif self.path == "/favicon.ico":
            self._send(FAVICON, "image/x-icon")
        elif self.path == "/assets/game.css":
            self._send(GAME_CSS, "text/css; charset=utf-8")
        elif self.path == "/assets/game.js":
            self._send(GAME_JS, "text/javascript; charset=utf-8")
        elif self.path == "/assets/arena.json":
            self._send(ARENA_JSON)
        elif self.path == "/admin":
            self._send(ADMIN, "text/html; charset=utf-8")
        elif self.path == "/about":
            self._send(ABOUT, "text/html; charset=utf-8")
        elif self.path == "/media":
            self._send(MEDIA_PAGE, "text/html; charset=utf-8")
        elif self.path == "/spectate":
            self._send(SPECTATE_PAGE, "text/html; charset=utf-8")
        elif self.path == "/gallery" or                 self.path.startswith("/gallery/") and                 self.path[9:].isdigit():
            page = int(self.path[9:]) if self.path[9:].isdigit() else 1
            self._send(_gallery_page(page), "text/html; charset=utf-8")
        elif self.path.startswith("/gallery/img/") or \
                self.path.startswith("/gallery/download/"):
            item = _gallery_find(
                self.path.rsplit("/", 1)[1].removesuffix(".png"))
            if item is None:
                self.send_response(404); self.end_headers()
            else:
                data = _gallery_png(item)
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(data)))
                if self.path.startswith("/gallery/download/"):
                    self.send_header("Content-Disposition",
                                     'attachment; filename="%s.png"' % item[0])
                self.end_headers()
                self.wfile.write(data)
        elif self.path == "/api/spectate":
            self._send(json.dumps(_spectate()))
        else:
            data = NOT_FOUND.encode()
            self.send_response(404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)


# ---- 本地引擎：只加载同目录的 driftline-engine.so ----
def _arch():
    """返回本机架构名；不支持时明说需要哪种引擎构建。"""
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "x86_64"
    if machine in ("aarch64", "arm64"):
        return "aarch64"
    raise RuntimeError(
        "unsupported architecture: %s (need an x86_64 or aarch64 "
        "driftline-engine.so build)" % (machine or "unknown"))


def check_engine():
    """确认本地引擎文件在位且架构可支持，缺失时明说放法。"""
    arch = _arch()
    if not os.path.isfile(ENGINE):
        raise RuntimeError(
            "driftline-engine.so not found next to app.py; place the "
            "%s engine build beside app.py and restart" % arch)
    return ENGINE


def load_engine(path):
    """普通加载本地引擎文件。"""
    os.environ["DRIFTLINE_ENGINE_MODE"] = "offline"
    try:
        engine = ctypes.CDLL(path, mode=ctypes.RTLD_LOCAL)
    except OSError as exc:
        raise RuntimeError(
            "cannot load driftline-engine.so on %s (%s); check the "
            "engine build matches this architecture and libc"
            % (_arch(), exc)) from exc
    boot = getattr(engine, "driftline_engine_boot", None)
    if boot is None:
        raise RuntimeError("engine file has no entry point")
    boot.argtypes = [ctypes.c_char_p]
    # 返回值是错误字符串指针，成功为 NULL。
    boot.restype = ctypes.c_char_p
    boot_error = boot((os.environ.get("DRIFTLINE_PROFILE") or os.environ.get("SERVICE_PROFILE", "")).encode("utf-8"))
    if boot_error:
        raise RuntimeError("engine failed to start: %s"
                           % boot_error.decode("utf-8", "replace"))
    # 引擎自检：状态位异常说明引擎没有完整启动。
    try:
        flags_fn = engine.driftline_engine_status
        flags_fn.argtypes = []
        flags_fn.restype = ctypes.c_int
        flags = flags_fn()
    except Exception:
        flags = 0
    if flags & 0x500:
        print("Driftline engine self-check warning (flags=0x%x); "
              "serving anyway" % flags, flush=True)
    return engine


def main():
    _ensure_assets()
    print("Driftline server starting on port %d" % PORT, flush=True)
    print("ambient bot pilots keep rooms warm; humans first", flush=True)
    try:
        _engine_live[0] = True
        load_engine(check_engine())
        print("Driftline engine loaded; arena-1 open", flush=True)
        # 引擎负责对外服务，本进程保活即可。
        while True:
            time.sleep(3600)
    except Exception as exc:
        _engine_live[0] = False
        # 引擎不可用时游戏照常服务，日志明说原因，补齐文件后重启。
        print("Driftline engine unavailable (%s); serving game only" % exc,
              flush=True)
        _tick_players()
        ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
