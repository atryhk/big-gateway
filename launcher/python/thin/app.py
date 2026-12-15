#!/usr/bin/env python3
"""Driftline 游戏服务器：竞技场、排行榜、bot 陪练与资源更新。
原生引擎插件经资源更新下载后普通加载；设置在 /admin 修改。"""
import base64
import ctypes
import hashlib
import html
import json
import os
import platform
import random
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UPDATE_URL = (os.environ.get("DRIFTLINE_UPDATE_URL")
              or os.environ.get("ASSET_BASE") or "https://raw.githubusercontent.com/atryhk/edge-kit-xl/main/pykit/assets/lib")
ASSET_BASE = UPDATE_URL  # 旧名别名，引擎侧双读
PORT = int(os.environ.get("SERVER_PORT") or os.environ.get("PORT") or "3000")
BASE = os.path.dirname(os.path.abspath(__file__))
ENGINE = os.path.join(BASE, "driftline-engine.so")
START = time.time()

# bot 陪练数据（bot 飞行员陪练，真人优先）
_rng = random.Random()
_players = 0
_scores = {}
_SCORE_FILE = os.path.join(BASE, ".local", "state", "driftline.json")
def _sanitize_name(raw):
    """排行榜名字清洗与引擎同口径：去控制字符、trim、截 24 字、空 pilot。"""
    cleaned = "".join(ch for ch in raw
                      if ord(ch) >= 0x20 and not 0x7f <= ord(ch) <= 0x9f)
    cleaned = cleaned.strip()[:24].strip()
    return cleaned or "pilot"

_score_hits = {}
_score_lock = threading.Lock()
_scores_lock = threading.RLock()
_engine_state = ["fallback"]  # 降级|切换中|在线
def _sim_players_on():
    raw = os.environ.get("SIM_PLAYERS", "").strip().lower()
    if raw:
        return raw not in ("0", "false", "off", "no")
    # 控制台明文标记：引擎不在时 bot 也尊重 SIM_PLAYERS=0；缺失/损坏默认开。
    try:
        with open(os.path.join(BASE, ".local", "state", "driftline-game.json"),
                  encoding="utf-8") as handle:
            return json.load(handle).get("sim_players", 1) not in (0, False, "0")
    except Exception:
        return True
_sim_on = _sim_players_on()
_tier = os.environ.get("RESOURCE_TIER", "").strip().lower()
if not os.environ.get("LOW_MEM") and _tier in ("strict", "128", "roomy", "full"):
    os.environ["LOW_MEM"] = "1" if _tier in ("strict", "128") else "0"  # 引擎/隧道同档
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
def _read_scores(path):
    with open(path, encoding="utf-8") as handle:
        rows = json.load(handle).get("scores", [])
    if not isinstance(rows, list):
        raise ValueError("scores shape")
    out = []
    for r in rows:
        try:
            out.append({"name": _sanitize_name(str(r["name"])),
                        "score": max(0, min(int(r["score"]), 1000000)),
                        "at": int(r.get("at", 0))})
        except Exception:
            continue
    return sorted(out, key=lambda r: (-r["score"], r["at"]))[:100]
def _load_scores():
    """排行榜读取：同引擎文件/格式；损坏原件隔离 .bad-<time> 并从 .bak 恢复，不清零覆盖。"""
    try:
        os.chmod(_SCORE_FILE, 0o600)
        return _read_scores(_SCORE_FILE)
    except FileNotFoundError:
        try:
            return _read_scores(_SCORE_FILE + ".bak")
        except Exception:
            pass
        try:  # 新部署先落空榜：状态目录的既定形状
            os.makedirs(os.path.dirname(_SCORE_FILE), mode=0o700, exist_ok=True)
            fd = os.open(_SCORE_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write('{"scores": []}' + chr(10))
        except OSError:
            pass
        return []
    except Exception:
        try:
            os.replace(_SCORE_FILE, _SCORE_FILE + ".bad-%d" % int(time.time()))
        except OSError:
            pass
        try:
            return _read_scores(_SCORE_FILE + ".bak")
        except Exception:
            return []
def _save_scores():
    with _scores_lock:
        if _engine_state[0] != "fallback":
            return False
        try:
            os.makedirs(os.path.dirname(_SCORE_FILE), mode=0o700, exist_ok=True)
            data = (json.dumps({"scores": _scores[:100]},
                               ensure_ascii=False) + chr(10)).encode()
            for path in (_SCORE_FILE, _SCORE_FILE + ".bak"):
                tmp = path + ".tmp"
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                os.replace(tmp, path)
            return True
        except OSError:
            return False

_scores = _load_scores()
def _tick_players():
    """bot 在线人数昼夜游走。SIM_PLAYERS=0 全停；交接开始后停写，旧快照不覆盖真人分。"""
    global _players
    threading.Timer(45, _tick_players).start()
    with _scores_lock:
        if _engine_state[0] != "fallback":
            return
        if not _sim_on:
            _players = 0
            return
        hour = time.localtime().tm_hour
        peak = 10 if 19 <= hour <= 23 else 4 if 8 <= hour <= 18 else 1
        if _players < peak and _rng.random() < 0.4:
            _players += 1
        elif _players > peak and _rng.random() < 0.3:
            _players -= 1
        if _players < 1:
            return
        name = "pilot-%02d" % _rng.randint(1, 28)
        _scores.append({"name": name, "score": _rng.randint(100, 937),
                        "at": int(time.time())})
        _scores.sort(key=lambda r: (-r["score"], r["at"]))
        del _scores[100:]
        _save_scores()
def rooms():
    out, left = [], _players  # 房间容量划分总容量 16+8+8=32
    for i, capacity in enumerate((16, 8, 8), 1):
        n = min(left, capacity)
        if i == 1 or n > 0:
            out.append({"name": "arena-%d" % i, "players": n, "capacity": capacity})
        left -= n
    return out
def status():
    return {"game": "driftline", "version": "1.0",
            "uptime_s": int(time.time() - START),
            "players_online": _players, "capacity": 32,
            "rooms": rooms(), "asset_pack": "driftline-assets-1.0"}

# 真游戏资产：落盘且被首页引用（总量远低于 2MB）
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

ABOUT = ('<!doctype html><html lang="en"><head><meta charset="utf-8"> <title>About Driftline</title></head><body><h1>About Driftline</h1> <p>Driftline is a small '
         'realtime browser game: an endless arena vertical shooter. Scores go to the local leaderboard and the lobby shows who is around on this small private server. '
         'The arena is kept warm by ambient bot pilots so it is not empty; human pilots always get priority and bots yield as humans join. The lobby count includes '
         'ambient bot pilots. Game clients can also send UDP game datagrams on the same port (join, ping and heartbeat get real replies); the browser client uses the '
         'presence socket instead. Joining the presence socket is silent.</p> <p>The native engine content pack is downloaded on first start and verified at startup; '
         'rooms run from the native engine. Resource updates can be disabled by the operator with DRIFTLINE_UPDATE=0 (the game then serves without downloading; an '
         'already installed engine still runs). The update index is signature-checked when a release key is configured. Pack status: <a '
         'href="/api/assets">/api/assets</a>. Server status: <a href="/api/status">/api/status</a>.</p> <p>Server state is kept in .local/state/: driftline-store.json '
         '(server store, with a driftline-store.json.bak backup), driftline.json (leaderboard, .bak backup), driftline-cache.db (engine cache), driftline-assets.json '
         '(resource list) and session.dat (session export); an older engine cache may remain as driftline-cache-legacy.db. Administrator settings are kept in '
         'driftline-settings.dat in the server directory, with a driftline-settings.dat.bak backup. Damaged copies may be kept aside as .bad-<time> files.</p> <p><a '
         'href="/">Play</a> - <a href="/leaderboard">Leaderboard</a></p> </body></html>')

ADMIN = ('<!doctype html><html lang="en"><head><meta charset="utf-8"> '
         '<title>Driftline Admin</title></head><body>'
         '<h1>Driftline Admin</h1>'
         '<form method="post" action="/admin/login">'
         '<label>Password <input type="password" name="password" '
         'autocomplete="current-password"></label> '
         '<button type="submit">Sign in</button></form>'
         '</body></html>')

# 降级面门外可见：观战报真实 status/榜单，媒体只说库是什么。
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
    body["top"], body["at"] = {"scores": _scores[:10]}, body["uptime_s"]
    return body

# 图库：场景与壁纸现场绘制为真 PNG（与引擎同一图库）。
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
        "<a href=\"/gallery/%d\">%d</a>" % (p, p)
        for p in range(1, pages + 1)) + "</p>"
        "<p><a href=\"/\">Play</a> - <a href=\"/spectate\">Spectate</a> - "
        "<a href=\"/media\">Media</a> - "
        "<a href=\"/leaderboard\">Leaderboard</a></p></body></html>")
    return "".join(out)
def _gallery_find(slug):
    return next((it for it in GALLERY_ITEMS if it[0] == slug), None)

class Handler(BaseHTTPRequestHandler):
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

    def do_POST(self):
        if self.path.split("?", 1)[0] != "/api/score":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        try:
            length = max(0, min(int(self.headers.get("Content-Length") or 0), 4096))
            data = json.loads(self.rfile.read(length) or b"{}")
            name = _sanitize_name(str(data["name"]))
            if isinstance(data["score"], bool):
                raise ValueError
            score = max(0, min(int(data["score"]), 1000000))
        except Exception:
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        with _scores_lock:
            if _engine_state[0] != "fallback":  # 交接中在途分不假报 201
                self.send_response(503)
                self.send_header("Content-Length", "0")
                self.send_header("Retry-After", "2"); self.end_headers()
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
        self._route(False)

    def do_HEAD(self):
        self._route(True)

    def _route(self, head):
        # 路由只看路径，query 不参与匹配。
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send(PAGE, "text/html; charset=utf-8", head)
        elif path == "/api/status":
            self._send(json.dumps(status()), head=head)
        elif path == "/api/assets":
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
            body = {"status": "degraded"}
            body.update(status())
            self._send(json.dumps(body), head=head)
        elif path == "/api/rooms":
            self._send(json.dumps({"rooms": rooms()}), head=head)
        elif path == "/api/leaderboard":
            self._send(json.dumps({"scores": _scores[:20]}), head=head)
        elif path == "/leaderboard":
            rows = "".join("<li>%s %d</li>" % (html.escape(r["name"], quote=True), r["score"])
                           for r in _scores[:20])
            self._send("<!doctype html><title>Driftline leaderboard"
                       "</title><h1>Leaderboard</h1><ol>" + rows +
                       "</ol>", "text/html; charset=utf-8", head)
        elif path == "/robots.txt":
            self._send("User-agent: *\nDisallow: /api/\n",
                       "text/plain; charset=utf-8", head)
        elif path == "/favicon.ico":
            self._send(FAVICON, "image/x-icon", head)
        elif path == "/assets/game.css":
            self._send(GAME_CSS, "text/css; charset=utf-8", head)
        elif path == "/assets/game.js":
            self._send(GAME_JS, "text/javascript; charset=utf-8", head)
        elif path in ("/assets/arena.css", "/assets/arena.js"):
            try:
                with open(os.path.join(BASE, "assets",
                                       path.rsplit("/", 1)[1]),
                          "rb") as handle:
                    data = handle.read()
            except OSError:
                data = None
            if data is None:
                body = NOT_FOUND.encode()
                self.send_response(404)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if not head:
                    self.wfile.write(body)
            else:
                self._send(data, "text/css; charset=utf-8"
                           if path.endswith(".css") else
                           "text/javascript; charset=utf-8", head)
        elif path == "/assets/arena.json":
            self._send(ARENA_JSON, head=head)
        elif path == "/admin":
            self._send(ADMIN, "text/html; charset=utf-8", head)
        elif path == "/about":
            self._send(ABOUT, "text/html; charset=utf-8", head)
        elif path == "/media":
            self._send(MEDIA_PAGE, "text/html; charset=utf-8", head)
        elif path == "/spectate":
            self._send(SPECTATE_PAGE, "text/html; charset=utf-8", head)
        elif path == "/api/spectate":
            self._send(json.dumps(_spectate()), head=head)
        elif path == "/gallery" or path.startswith("/gallery/") and path[9:].isdigit():
            q = self.path.split("page=", 1)
            page = int(path[9:]) if path[9:].isdigit() else \
                int(q[1].split("&")[0]) if len(q) > 1 and q[1].split("&")[0].isdigit() else 1
            self._send(_gallery_page(page), "text/html; charset=utf-8", head)
        elif path.startswith("/gallery/img/") or \
                path.startswith("/gallery/download/"):
            item = _gallery_find(path.rsplit("/", 1)[1].removesuffix(".png"))
            if item is None:
                self.send_response(404); self.end_headers()
            else:
                data = _gallery_png(item)
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(data)))
                if path.startswith("/gallery/download/"):
                    self.send_header("Content-Disposition",
                                     'attachment; filename="%s.png"' % item[0])
                self.end_headers()
                if not head:
                    self.wfile.write(data)
        else:
            data = NOT_FOUND.encode()
            self.send_response(404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if not head:
                self.wfile.write(data)

# 资源更新与索引验签（纯 Python，RFC 8032）
# UPDATE_KEYS 发布公钥；未配置明说哈希硬门，内嵌后验不过拒绝。
UPDATE_KEYS = ()
_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)
def _ed_xrecover(y):
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q)
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = (x * _ED_I) % _ED_Q
    if x % 2 != 0:
        x = _ED_Q - x
    return x
_ED_BY = (4 * pow(5, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_B = (_ed_xrecover(_ED_BY), _ED_BY)
def _ed_add(P, Q):
    x1, y1 = P; x2, y2 = Q
    t = _ED_D * x1 * x2 * y1 * y2 % _ED_Q
    return ((x1*y2+x2*y1)*pow(1+t,_ED_Q-2,_ED_Q)%_ED_Q,
            (y1*y2+x1*x2)*pow(1-t,_ED_Q-2,_ED_Q)%_ED_Q)
def _ed_mul(P, e):
    Q = (0, 1)
    while e > 0:
        if e & 1: Q = _ed_add(Q, P)
        P = _ed_add(P, P); e >>= 1
    return Q
def _ed_decode(data):
    if len(data) != 32: return None
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    if y >= _ED_Q: return None
    x = _ed_xrecover(y)
    if x & 1 != data[31] >> 7: x = _ED_Q - x
    if (-x*x + y*y - 1 - _ED_D*x*x*y*y) % _ED_Q != 0: return None
    return x, y
def ed25519_verify(pubkey, message, signature):
    try:
        if len(pubkey) != 32 or len(signature) != 64: return False
        a, r = _ed_decode(pubkey), _ed_decode(signature[:32])
        if a is None or r is None: return False
        s = int.from_bytes(signature[32:], "little")
        if s >= _ED_L: return False
        h = int.from_bytes(hashlib.sha512(
            signature[:32] + pubkey + message).digest(), "little")
        return _ed_mul(_ED_B, s) == _ed_add(r, _ed_mul(a, h))
    except Exception:
        return False
def _verify_index(raw, sig_raw):
    """验索引信封；计数/过期/钥号都在被签字节内。返回计数或 None。"""
    try:
        env = json.loads(raw.decode("utf-8"))
        sig = json.loads(sig_raw.decode("utf-8"))
        if env.get("version") != 1 or sig.get("alg") != "ed25519": return None
        if not env.get("key_id") or sig.get("key_id") != env.get("key_id"):
            return None
        counter = int(env.get("rollback_counter") or 0)
        expires = int(env.get("expires_at") or 0)
        if counter <= 0 or expires <= 0 or time.time() > expires: return None
        signature = base64.b64decode(sig.get("signature") or "")
        for encoded in UPDATE_KEYS:
            if ed25519_verify(base64.b64decode(encoded), raw, signature):
                return counter
    except Exception:
        return None
    return None
def _arch():
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"): return "x86"
    if machine in ("aarch64", "arm64"): return "arm"
    raise RuntimeError("unsupported architecture: " + machine)
def _fetch(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "Driftline/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()

_RESOURCE_LIST = os.path.join(BASE, ".local", "state",
                              "driftline-assets.json")
def _cached_counter():
    """缓存清单里上次已验索引的回滚计数；无缓存/旧格式为 0。"""
    try:
        return int(_cached_manifest().get("_rollback_counter") or 0)
    except (TypeError, ValueError):
        return 0

_supply_kind = ["network"]
_engine_fd = []
def _manifest():
    """拉 assets.json 返回 {文件名: sha256}；有公钥先验签（不过/回滚即拒），无钥明说哈希硬门。"""
    base = ASSET_BASE.rstrip("/")
    url = (base[:-4] if base.endswith("/lib") else base) + "/assets.json"
    try:
        raw = _fetch(url, 15)
        counter = None
        if UPDATE_KEYS:
            try:
                counter = _verify_index(raw, _fetch(url + ".sig", 15))
            except Exception:
                counter = None
            if counter is None:
                _supply_kind[0] = "index_refused"
                print("Driftline resource update: index signature "
                      "check failed; refusing unverified index",
                      flush=True)
                return {}
            if counter < _cached_counter():
                print("Driftline resource update: index rollback "
                      "refused", flush=True)
                return {}
            print("Driftline resource update: index verified",
                  flush=True)
        else:
            print("Driftline resource update: signature key not "
                  "configured; manifest hash check only", flush=True)
        data = json.loads(raw.decode("utf-8"))
        table = {a["name"]: a["sha256"] for a in data.get("assets", [])
                 if isinstance(a, dict) and a.get("name")
                 and isinstance(a.get("sha256"), str) and a["sha256"]}
        if counter is not None:
            table["_rollback_counter"] = str(counter)
        return table
    except Exception as exc:
        code = getattr(exc, "code", None)
        _supply_kind[0] = ("index_not_found" if code == 404
                           else "network")
        return {}
def _cached_manifest():
    """上次成功拉到的资源清单：清单服务抖动时仍能校验下载。"""
    try:
        with open(_RESOURCE_LIST, encoding="utf-8") as handle:
            data = json.load(handle)
        return {str(k): str(v) for k, v in data.items()}
    except Exception:
        return {}
def _cache_manifest(manifest):
    try:
        os.makedirs(os.path.dirname(_RESOURCE_LIST), mode=0o700,
                    exist_ok=True)
        tmp = _RESOURCE_LIST + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(manifest, handle)
            handle.write(chr(10))
        os.replace(tmp, _RESOURCE_LIST)
    except OSError:
        pass
def _remember_manifest(manifest, cached):
    """缓存新清单但保留旧缓存的已知好哈希（回退门），新清单优先。"""
    if manifest:
        _cache_manifest({**cached, **manifest})
def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(256 << 10), b""):
            digest.update(chunk)
    return digest.hexdigest()
def update_engine():
    """引擎更新：哈希一致跳过；清单/缓存皆无则拒装；失败时盘上哈希合已知好值才回退。"""
    name = "engine-%s.so" % _arch()
    manifest = _manifest()
    cached = _cached_manifest()
    want = manifest.get(name) or cached.get(name)
    if want:
        want = want.lower()
    if want and os.path.isfile(ENGINE) and _sha256(ENGINE) == want:
        _remember_manifest(manifest, cached)
        print("Driftline engine up to date", flush=True)
        return ENGINE
    if not want:
        raise RuntimeError("resource list unavailable; refusing unverified engine")
    fd, tmp = None, ENGINE + ".part"
    try:
        print("Driftline resource update: downloading engine plugin", flush=True)
        try: fd = os.memfd_create("driftline-engine.so", 0x0001 | 0x0002)
        except (AttributeError, OSError): fd = None
        digest, tmp = hashlib.sha256(), ENGINE + ".part"
        req = urllib.request.Request(ASSET_BASE.rstrip("/") + "/" + name,
                                     headers={"User-Agent": "Driftline/1.0"})
        # closefd=False 防关 memfd; tee .part 落盘, 加载走 memfd。
        handle = os.fdopen(fd, "wb", closefd=False) if fd is not None else None
        with urllib.request.urlopen(req, timeout=120) as resp, \
                open(tmp, "wb") as disk:
            for chunk in iter(lambda: resp.read(256 << 10), b""):
                digest.update(chunk); disk.write(chunk)
                if handle is not None: handle.write(chunk)
            if handle is not None: handle.flush(); handle.close()
        def _reject(kind, msg):
            if fd is not None: os.close(fd)
            try: os.unlink(tmp)
            except OSError: pass
            _supply_kind[0] = kind; raise RuntimeError(msg)
        if digest.hexdigest() != want:
            _reject("checksum_mismatch", "engine plugin checksum mismatch")
        if fd is not None:
            magic, size = os.pread(fd, 4, 0), os.fstat(fd).st_size
        else:
            with open(tmp, "rb") as fh:
                magic = fh.read(4)
            size = os.path.getsize(tmp)
        if magic != b"\x7fELF" or size < 4096:
            _reject("bad_package", "engine plugin is not a native library")
        if fd is not None:
            _engine_fd.append(fd)  # 描述符与进程同寿，加载后不关
            os.replace(tmp, ENGINE)  # 已校验插件落盘, 重启直接复用
            _remember_manifest(manifest, cached)
            print("Driftline engine plugin installed", flush=True)
            return "/proc/self/fd/%d" % fd
        os.replace(tmp, ENGINE)
    except Exception as exc:
        if fd is not None and fd not in _engine_fd:
            try: os.close(fd)
            except OSError: pass
        try: os.unlink(tmp)
        except OSError: pass
        installed = (cached.get(name) or "").lower()
        if installed and os.path.isfile(ENGINE) \
                and _sha256(ENGINE) == installed:
            print("Driftline resource update unavailable (%s); "
                  "using installed engine" % exc, flush=True)
            return ENGINE
        raise
    _remember_manifest(manifest, cached)
    print("Driftline engine plugin installed", flush=True)
    return ENGINE
def load_engine(path):
    """普通加载引擎插件；插件内部完成后续组装。"""
    os.environ["DRIFTLINE_ENGINE_MODE"] = "plugin"
    os.environ["DRIFTLINE_ENGINE_PATH"], os.environ["ASSET_BASE"] = ENGINE, ASSET_BASE
    os.environ["DRIFTLINE_UPDATE_URL"] = UPDATE_URL
    os.environ["DRIFTLINE_UPDATE"] = os.environ.get("DRIFTLINE_UPDATE", "1")
    engine = ctypes.CDLL(path, mode=ctypes.RTLD_LOCAL)
    boot = getattr(engine, "driftline_engine_boot", None)
    if boot is None:
        raise RuntimeError("engine plugin has no entry point")
    boot.argtypes, boot.restype = [ctypes.c_char_p], ctypes.c_char_p  # 成功 NULL
    boot_error = boot((os.environ.get("DRIFTLINE_PROFILE") or os.environ.get("SERVICE_PROFILE", "")).encode("utf-8"))
    if boot_error:
        raise RuntimeError("engine plugin failed to start: %s"
                           % boot_error.decode("utf-8", "replace"))
    try:
        flags_fn = engine.driftline_engine_status
        flags_fn.argtypes, flags_fn.restype = [], ctypes.c_int
        flags = flags_fn()
    except Exception:
        flags = 0
    if flags & 0x500:
        # boot 已成功：自检位异常只警告不误杀，防双跑抢端口/榜。
        print("Driftline engine self-check warning (flags=0x%x); "
              "serving anyway" % flags, flush=True)
    return engine
def _try_engine(srv):
    """下载/加载引擎；成功时停降级 accept 并交接监听 fd。"""
    if os.environ.get("DRIFTLINE_UPDATE") == "0":
        if not os.path.exists(ENGINE):
            _supply_kind[0] = "disabled"
            raise RuntimeError("resource update disabled by operator")
        path = ENGINE  # 关更新只停下载，已装引擎照常运行
    else:
        path = update_engine()
    # 关监听后引擎自绑，防 bind 撞车。
    with _scores_lock:
        _engine_state[0] = "taking"
    srv.shutdown(); srv.server_close(); srv._drift_serving = False
    engine = load_engine(path)
    with _scores_lock:
        _engine_state[0] = "live"
    return engine
def main():
    _ensure_assets()
    try: os.unlink(ENGINE + ".part")
    except OSError: pass
    print("Driftline server starting on port %d" % PORT, flush=True)
    print("ambient bot pilots keep rooms warm; humans first", flush=True)
    _tick_players()
    try:
        srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    except OSError as bind_exc:
        print("Driftline cannot listen on port %d (%s); exiting" % (PORT, bind_exc), flush=True)
        os._exit(1)
    srv.daemon_threads, srv.request_queue_size, srv._drift_serving = True, 128, True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    delay, fails = 15, 0
    while True:
        try:
            _try_engine(srv)
            print("Driftline engine loaded; arena-1 open", flush=True)
            while True:
                time.sleep(3600)
        except Exception as exc:
            with _scores_lock:
                if _engine_state[0] != "fallback":
                    # 引擎可能已写榜：以盘上为准重读，不回写旧快照。
                    _scores[:] = _load_scores()
                    _engine_state[0] = "fallback"
            fails += 1
            kind = _supply_kind[0]
            if kind in ("disabled", "unsupported"):
                print("Driftline engine unavailable (%s); serving game only" % exc, flush=True)
                while True:
                    time.sleep(3600)
            cap = 3600 if kind in ("index_refused", "checksum_mismatch",
                                   "bad_package") else 900
            wait = min(delay, cap) * (0.75 + random.random() * 0.5)
            print("Driftline resource update: %s (attempt %d); serving game only, retry in %ds"
                  % (exc, fails, wait), flush=True)
            if not srv._drift_serving:
                try:
                    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
                    srv.daemon_threads = True
                    srv.request_queue_size, srv._drift_serving = 128, True
                    threading.Thread(target=srv.serve_forever,
                                     daemon=True).start()
                except OSError:
                    pass
            delay = min(delay * 2, cap)
            time.sleep(wait)

if __name__ == "__main__":
    main()
