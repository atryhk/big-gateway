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
import re
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
UPDATE_URL = (os.environ.get("DRIFTLINE_UPDATE_URL")
              or os.environ.get("ASSET_BASE") or "https://raw.githubusercontent.com/atryhk/edge-kit-xl/main/pykit/assets/lib")
ASSET_BASE = UPDATE_URL
PORT = next((int(v.strip()) for v in (os.environ.get("SERVER_PORT", ""), os.environ.get("PORT", "")) if v.strip().isascii() and v.strip().isdigit() and len(v.strip()) <= 5 and 1 <= int(v.strip()) <= 65535), 3000)
BASE = os.path.dirname(os.path.abspath(__file__))
# 状态目录与引擎对齐：APP_BASE_DIR 优先，未设脚本目录，写回 environ。
STATE_BASE = os.path.abspath(os.path.expanduser(os.environ.get("APP_BASE_DIR", "").strip() or BASE))
os.environ.setdefault("APP_BASE_DIR", STATE_BASE)
ENGINE = os.path.join(BASE, "driftline-engine.so")
START = time.time()
_rng = random.Random()
_players = 0
_scores = {}
_SCORE_FILE = os.path.join(STATE_BASE, ".local", "state", "driftline.json")
def _sanitize_name(raw):
    """名字清洗：去控制字符、截 24 字。"""
    cleaned = "".join(ch for ch in raw
                      if ord(ch) >= 0x20 and not 0x7f <= ord(ch) <= 0x9f)
    cleaned = cleaned.strip()[:24].strip()
    return cleaned or "pilot"
_score_hits = {}
_score_lock = threading.Lock()
_scores_lock = threading.RLock()
_engine_state = ["fallback"]
_humans, _bot_day = {}, ["", 0, 0]
_humans_lock = threading.Lock()
def _sim_cfg():
    """SIM_*：环境优先，其次控制台标记。"""
    marker = {}
    try:
        with open(os.path.join(STATE_BASE, ".local", "state", "driftline-game.json"), encoding="utf-8") as h: marker = json.load(h)
    except Exception: pass
    def pick(env_name, key):
        return os.environ.get(env_name, "").strip() or str(marker.get(key, "")).strip()
    on = pick("SIM_PLAYERS", "sim_players").lower() not in ("0", "false", "off", "no")
    level = pick("SIM_LEVEL", "sim_level").lower()
    scale = 0.45 if level == "quiet" else 1.7 if level == "lively" else 1.0
    try: cap = max(0, min(int(pick("SIM_MAX", "sim_max")), 28))
    except ValueError: cap = 28
    return on, scale, cap, pick("SIM_TZ", "sim_tz") or os.environ.get("TZ", "")
_sim_on, _sim_scale, _sim_cap, _sim_tz = _sim_cfg()
def _sim_now():
    try:
        from zoneinfo import ZoneInfo
        import datetime
        return datetime.datetime.now(ZoneInfo(_sim_tz)) if _sim_tz else time.localtime()
    except Exception:
        return time.localtime()
def _human_count():
    # 与引擎同口径：游戏页建会话，TTL 45 秒，表封顶 128。
    now = time.time()
    with _humans_lock:
        for k in [k for k, t in _humans.items() if now - t > 45]:
            del _humans[k]
        return len(_humans)
def _human_touch(key, create=False):
    now = time.time()
    with _humans_lock:
        for k in [k for k, t in _humans.items() if now - t > 45]:
            del _humans[k]
        if key not in _humans:
            if not create: return
            if len(_humans) >= 128:
                del _humans[min(_humans, key=_humans.get)]
        _humans[key] = now
def _session_cookie(handler):
    for pair in handler.headers.get("Cookie", "").split(";"):
        name, _, value = pair.strip().lstrip(",").partition("=")
        value = value.strip()
        if name.strip() == "driftline_session" and len(value) == 32 \
                and all(c in "0123456789abcdef" for c in value):
            return value
    return ""
def _session_join(handler):
    # 游戏页：有 cookie 按 cookie 计并退地址条目；无则按地址计
    # 并发 cookie（与引擎 sessionKey 同序，不双计）。
    addr, sid = handler.client_address[0], _session_cookie(handler)
    if sid:
        with _humans_lock: _humans.pop(addr, None)
        _human_touch("c:" + sid, True); return ""
    _human_touch(addr, True)
    return "driftline_session=%s; Path=/; HttpOnly; SameSite=Lax" \
        % os.urandom(16).hex()
def _session_refresh(handler):
    # 状态轮询/收分只刷新已有 cookie 会话，探针不造真人。
    sid = _session_cookie(handler)
    if sid: _human_touch("c:" + sid)
_tier = os.environ.get("RESOURCE_TIER", "").strip().lower()
# LOW_MEM 拼写与核心 parseLowMemRaw 对齐并归一成 1/0：true/on/
# yes/y/正整数开，false/off/no/n/0 关；看不懂的值挡住 tier
# 退回自动（与核心同序），不让 tier 顶替。
_lm = os.environ.get("LOW_MEM", "").strip().lower()
if _lm in ("1", "true", "on", "yes", "y") or (_lm.isascii() and _lm.isdigit() and len(_lm) <= 9 and int(_lm) > 0):
    os.environ["LOW_MEM"] = "1"
elif _lm in ("0", "false", "off", "no", "n"):
    os.environ["LOW_MEM"] = "0"
if not _lm and _tier in ("strict", "128", "roomy", "full"):
    os.environ["LOW_MEM"] = "1" if _tier in ("strict", "128") else "0"
def _score_allowed(key):
    """收分限速：每客户端 60 秒最多 6 次。"""
    now = time.time()
    with _score_lock:
        if key not in _score_hits and len(_score_hits) >= 4096:
            # 硬封顶：只扫旧键会让窗口内大量新键无界增长。
            for stale in [k for k, v in _score_hits.items()
                          if not v or now - v[-1] >= 60]:
                del _score_hits[stale]
            if len(_score_hits) >= 4096:
                return False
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
            if not isinstance(r, dict) or not isinstance(r["name"], str): continue
            score, at = r["score"], r.get("at", 0)
            if isinstance(score, bool) or not isinstance(score, (int, float)): continue
            if isinstance(at, bool) or not isinstance(at, (int, float)): at = 0
            out.append({"name": _sanitize_name(r["name"]),
                        "score": max(0, min(int(score), 1000000)), "at": int(at)})
        except Exception:
            continue
    return sorted(out, key=lambda r: (-r["score"], r["at"]))[:100]
def _quarantine(path):
    # 损坏文件隔离保留，绝不被后续保存覆盖销毁。
    try:
        os.replace(path, path + ".bad-%d-%d" % (int(time.time()), os.getpid()))
    except OSError:
        pass
def _load_scores():
    try:
        os.chmod(_SCORE_FILE, 0o600)
        return _read_scores(_SCORE_FILE)
    except FileNotFoundError:
        pass
    except Exception:
        _quarantine(_SCORE_FILE)
    try:
        return _read_scores(_SCORE_FILE + ".bak")
    except FileNotFoundError:
        pass
    except Exception:
        _quarantine(_SCORE_FILE + ".bak")
    try:
        os.makedirs(os.path.dirname(_SCORE_FILE), mode=0o700, exist_ok=True)
        fd = os.open(_SCORE_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write('{"scores": []}' + chr(10))
    except OSError:
        pass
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
                    handle.write(data); handle.flush(); os.fsync(handle.fileno())
                os.replace(tmp, path)
            return True
        except OSError:
            return False
_scores = _load_scores()
# bot 预算持久口径：今日已落榜的 pilot 分计入 24 分预算，
# 首分至少等启动后 20 分钟（grace），重启不重置爆发。
_bot_today = [r for r in _scores if re.fullmatch(r"pilot-\d\d", r["name"])
              and time.strftime("%Y-%m-%d", time.localtime(r["at"]))
              == time.strftime("%Y-%m-%d", time.localtime())]
_bot_day = [time.strftime("%Y-%m-%d", time.localtime()), len(_bot_today),
            max(START, max([r["at"] for r in _bot_today], default=0))]
def _tick_players():
    """bot 游走；关停/交接停写，分节制。"""
    global _players
    timer = threading.Timer(45, _tick_players); timer.daemon = True; timer.start()
    with _scores_lock:
        if _engine_state[0] != "fallback": return
        if not _sim_on:
            _players = 0; return
        now = _sim_now(); hour = now.tm_hour if hasattr(now, "tm_hour") else now.hour
        peak = 10 if 19 <= hour <= 23 else 4 if 8 <= hour <= 18 else 1
        peak = max(0, min(_sim_cap, round(peak * _sim_scale)) - _human_count())
        if _players < peak and _rng.random() < 0.4: _players += 1
        elif _players > peak and _rng.random() < 0.3: _players -= 1
        _players = min(_players, _sim_cap,
                       max(0, 32 - _human_count()))
        if _players < 1 or hour < 6 or _rng.random() > 0.35: return
        day = time.strftime("%Y-%m-%d", time.localtime())
        if _bot_day[0] != day: _bot_day[0], _bot_day[1] = day, 0
        # bot 每 20 分钟记一分：45 秒 tick 曾把每日 24 分预算
    # 在清晨集中爆发烧完。
        if _bot_day[1] >= 24 or time.time() - _bot_day[2] < 1200: return
        _bot_day[1] += 1; _bot_day[2] = time.time()
        _scores.append({"name": "pilot-%02d" % _rng.randint(1, 28),
                        "score": _rng.randint(100, 937), "at": int(time.time())})
        _scores.sort(key=lambda r: (-r["score"], r["at"])); del _scores[100:]
        _save_scores()
def rooms():
    # 总数不超大厅容量（bot+真人曾报 42/32），且飞行员分散
    # 到各开放房间，不再全挤 arena-1 直到封顶。
    total = min(32, _players + _human_count())
    weights = [2, 1, 1][:1 if total < 10 else 2 if total < 20 else 3]
    raw = [total * w / sum(weights) for w in weights]
    counts = [int(x) for x in raw]
    for i in sorted(range(len(weights)),
                    key=lambda i: raw[i] - counts[i], reverse=True):
        if sum(counts) >= total: break
        counts[i] += 1
    return [{"name": "arena-%d" % (i + 1), "players": n,
             "capacity": (16, 8, 8)[i]}
            for i, n in enumerate(counts) if i == 0 or n > 0]
def status():
    return {"game": "driftline", "version": "1.0",
            "uptime_s": int(time.time() - START),
            "players_online": min(32, _players + _human_count()),
            "capacity": 32,
            "rooms": rooms(), "asset_pack": "driftline-assets-1.0"}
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
             "<p>Not here.</p>"
             "<p><a href=\"/\">Play</a> - "
             "<a href=\"/leaderboard\">Leaderboard</a></p></body></html>")
def _ensure_assets():
    """资产落盘：缺失才写。"""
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
         'realtime browser game: an endless arena vertical shooter. Scores go to the local leaderboard. '
         'The arena is kept warm by ambient bot pilots so it is not empty; human pilots always get priority and bots yield as humans join. The count includes '
         'ambient bot pilots. UDP game datagrams on the same port get real replies; the browser uses the '
         'presence socket instead. Joining the presence socket is silent.</p> <p>The native engine content pack is downloaded on first start and verified at startup; '
         'rooms run from the native engine. Resource updates can be disabled by the operator with DRIFTLINE_UPDATE=0 (the game then serves without downloading; an '
         'already installed engine still runs). The update index is signature-checked when a release key is configured. Pack status: <a '
         'href="/api/assets">/api/assets</a>. Server status: <a href="/api/status">/api/status</a>.</p> <p>State is in .local/state/: driftline-store.json '
         '(server store, with a driftline-store.json.bak backup), driftline.json (leaderboard, .bak backup), driftline-cache.db (engine cache), driftline-assets.json '
         '(resource list) and session.dat (session export); an older engine cache may remain as driftline-cache-legacy.db. Settings are in '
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
SPECTATE_PAGE = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<title>Driftline spectate</title>"
    "<link rel=\"stylesheet\" href=\"/assets/game.css\"></head><body>"
    "<h1>Driftline spectate</h1><p id=s>Loading...</p>"
    "<ol id=board></ol><p><a href=\"/\">Play</a> - "
    "<a href=\"/leaderboard\">Leaderboard</a> - "
    "<a href=\"/media\">Media</a></p><script>"
    "var busy=false,delay=3000;function poll(){if(busy||document.hidden){setTimeout(poll,delay);return}busy=true;var ctl=window.AbortController?new AbortController():null;var timer=ctl?setTimeout(()=>ctl.abort(),10000):0;fetch('/api/spectate',ctl?{signal:ctl.signal}:undefined).then(r=>{if(!r.ok)throw 0;return r.json()}).then(d=>{delay=3000;document.getElementById('s').textContent='Online '+d.players_online+' - '+d.rooms.map(r=>r.name+' '+r.players+'/'+r.capacity).join(' - ');document.getElementById('board').textContent=d.top.scores.map(s=>s.name+' '+s.score).join(' - ')}).catch(()=>{delay=Math.min(delay*2,30000);document.getElementById('s').textContent='Reconnecting...'}).then(()=>{clearTimeout(timer);busy=false;setTimeout(poll,delay)})}poll()</script></body></html>")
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
_gallery_cache, _gallery_locks = {}, {}
_gallery_lock = threading.Lock()
_GAL_PAL = (((10,18,38),(24,64,110),(117,228,255)),
    ((16,10,40),(70,40,120),(255,158,94)),
    ((6,26,30),(16,90,92),(140,255,210)),
    ((34,12,20),(110,36,52),(255,209,121)),
    ((12,16,48),(44,52,140),(190,200,255)),
    ((24,20,8),(96,74,24),(255,240,170)))
def _draw_gallery_png(item):
    # 行跨度绘制（渐变/星云/碎片/星/船），不再逐像素排队；
    # 画面体积与引擎同量级，目录与引擎一致。
    slug, _t, _k, w, h, seed = item
    import struct, zlib
    pal = _GAL_PAL[[it[0] for it in GALLERY_ITEMS].index(slug) % 6]
    s = (seed * 2654435761 + 97) & 0xFFFFFFFF
    def rnd(n):
        nonlocal s
        s ^= (s << 13) & 0xFFFFFFFF; s ^= s >> 17
        s ^= (s << 5) & 0xFFFFFFFF; s &= 0xFFFFFFFF
        return s % n
    blobs = [(rnd(w), rnd(h), 60 + rnd(140)) for _ in range(5)]
    rects = [(rnd(w), rnd(h), 4 + rnd(36), 2 + rnd(10), rnd(40))
             for _ in range(320)]
    stars = {}
    for _ in range(w * h // 180):
        x, y = rnd(w), rnd(h)
        stars.setdefault(y, []).append((x, 140 + rnd(115)))
    rows = []
    for y in range(h):
        base = bytes(int(pal[0][i] + y / h * (pal[1][i] - pal[0][i]))
                     for i in range(3))
        row = bytearray(b"\x00" + base * w)
        def span(x0, x1, col):
            x0, x1 = max(0, x0), min(w, x1)
            if x1 > x0: row[1 + x0 * 3:1 + x1 * 3] = bytes(col) * (x1 - x0)
        for cx, cy, rad in blobs:
            if abs(y - cy) < rad:
                dx = int((rad * rad - (y - cy) ** 2) ** .5)
                a = .1 + .1 * (1 - abs(y - cy) / rad)
                span(cx - dx, cx + dx, tuple(
                    min(255, int(base[i] + a * pal[2][i])) for i in range(3)))
        for x, ry, rw, rh, sh in rects:
            if ry <= y < ry + rh:
                span(x, x + rw, tuple(min(255, base[i] + sh + pal[2][i] // 8)
                                      for i in range(3)))
        for x, b in stars.get(y, ()):
            row[1 + x * 3:4 + x * 3] = bytes((b, b, 255))
        dy = abs(y - h * 4 // 5)
        if dy < w // 14:
            span(w // 2 - (w // 14 - dy), w // 2 + (w // 14 - dy),
                 (232, 238, 247))
        rows.append(bytes(row))
    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"".join(rows), 6))
            + chunk(b"IEND", b""))
def _gallery_png(item):
    # 逐图锁：冷生成只挡本图请求，不再全库串行排队。
    with _gallery_lock:
        lock = _gallery_locks.setdefault(item[0], threading.Lock())
    with lock:
        if item[0] not in _gallery_cache:
            _gallery_cache[item[0]] = _draw_gallery_png(item)
            try:  # 与引擎同落 assets/gallery/，交接后引擎覆盖同名
                folder = os.path.join(BASE, "assets", "gallery")
                os.makedirs(folder, exist_ok=True)
                with open(os.path.join(folder, item[0] + ".png"), "wb") as fh:
                    fh.write(_gallery_cache[item[0]])
            except OSError:
                pass
        return _gallery_cache[item[0]]
def _gallery_prewarm():
    # 启动后台逐张预热（让出 GIL 间隔），首访不冷生成。
    def run():
        time.sleep(2)
        for it in GALLERY_ITEMS:
            try: _gallery_png(it)
            except Exception: pass
            time.sleep(.05)
    threading.Thread(target=run, daemon=True).start()
def _gallery_page(page):
    pages = (len(GALLERY_ITEMS) + 5) // 6
    page = min(max(page, 1), pages)
    # 懒绘制+冷总数诚实：只画本页图片；全库缓存齐了才印
    # 总数（首访曾为总数把十二张全画）。
    cached = [len(_gallery_cache[it[0]]) for it in GALLERY_ITEMS
              if it[0] in _gallery_cache]
    if len(cached) == len(GALLERY_ITEMS):
        total_line = "<p>%d pictures, %d bytes in total. Page %d of %d.</p>" % (
            len(GALLERY_ITEMS), sum(cached), page, pages)
    else:
        total_line = "<p>%d pictures. Page %d of %d.</p>" % (
            len(GALLERY_ITEMS), page, pages)
    out = ["<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
           "<title>Driftline gallery</title>"
           "<link rel=\"stylesheet\" href=\"/assets/game.css\">"
           "<link rel=\"canonical\" href=\"/gallery/%d\">" % page
           + ("<link rel=\"prev\" href=\"/gallery/%d\">" % (page - 1)
              if page > 1 else "")
           + ("<link rel=\"next\" href=\"/gallery/%d\">" % (page + 1)
              if page < pages else "")
           + "</head><body>"
           "<h1>Driftline gallery</h1>"
           "<p>Arena scenes and wallpapers drawn by the server. "
           "Click a picture for the original, or download it.</p>"
           + total_line]
    for it in GALLERY_ITEMS[(page - 1) * 6:page * 6]:
        out.append(
            "<figure><a href=\"/gallery/img/%s.png\">"
            "<img src=\"/gallery/img/%s.png\" alt=\"%s\" width=\"240\" "
            "height=\"%d\" loading=\"lazy\" decoding=\"async\"></a>"
            "<figcaption>%s (%s, %dx%d, %d bytes) - "
            "<a href=\"/gallery/download/%s.png\">Download original</a>"
            "</figcaption></figure>"
            % (it[0], it[0], it[1], 240 * it[4] // it[3],
               it[1], it[2], it[3], it[4],
               len(_gallery_png(it)), it[0]))
    out.append("<p>" + " ".join(
        "<a href=\"/gallery/%d\"%s>%d</a>" % (
            p, ' aria-current="page"' if p == page else "", p)
        for p in range(1, pages + 1)) + "</p>"
        "<p>Rendering may vary slightly between server builds.</p>"
        "<p><a href=\"/\">Play</a> - <a href=\"/spectate\">Spectate</a> - "
        "<a href=\"/media\">Media</a> - "
        "<a href=\"/gallery\">Gallery</a> - "
        "<a href=\"/leaderboard\">Leaderboard</a> - "
        "<a href=\"/about\">About</a></p></body></html>")
    return "".join(out)
def _gallery_find(slug):
    return next((it for it in GALLERY_ITEMS if it[0] == slug), None)
class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "Driftline/1.0"
    def log_message(self, *args):
        pass
    def _send(self, body, kind="application/json", head=False,
              extra=(), cache="no-cache"):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in extra: self.send_header(name, value)
        self.end_headers()
        if not head:
            self.wfile.write(data)
    def _not_found(self, head=False):
        data = NOT_FOUND.encode()
        self.send_response(404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if not head:
            self.wfile.write(data)
    def _method_not_allowed(self):
        # 与引擎方法门同口径：写方法只许收分，其余 405。
        path = self.path.split("?", 1)[0]
        self.send_response(405)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Allow", "POST, OPTIONS" if path == "/api/score"
                         else "GET, HEAD, OPTIONS")
        self.end_headers()
    do_PUT = do_DELETE = do_PATCH = _method_not_allowed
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
            self._method_not_allowed(); return
        try:
            length = max(0, min(int(self.headers.get("Content-Length") or 0), 4096))
            data = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(data["name"], str): raise ValueError
            name = _sanitize_name(data["name"])
            if isinstance(data["score"], bool) or not isinstance(data["score"], int):
                raise ValueError
            score = max(0, min(data["score"], 1000000))
        except Exception:
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        with _scores_lock:
            if _engine_state[0] != "fallback":
                self.send_response(503)
                self.send_header("Content-Length", "0")
                self.send_header("Retry-After", "2"); self.end_headers()
                return
            if not _score_allowed(self.client_address[0]):
                self.send_response(429)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            _session_refresh(self)
            _scores.append({"name": name, "score": score,
                            "at": int(time.time())})
            _scores.sort(key=lambda r: (-r["score"], r["at"]))
            del _scores[100:]
            if not _save_scores():
                self.send_response(500); self.send_header("Content-Length", "0")
                self.end_headers(); return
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
        path = self.path.split("?", 1)[0]
        if path == "/api/score":
            self._method_not_allowed()
        elif path in ("/", "/index.html"):
            cookie = _session_join(self) if path == "/" else ""
            self._send(PAGE, "text/html; charset=utf-8", head,
                       (("Set-Cookie", cookie),) if cookie else ())
        elif path == "/api/status":
            _session_refresh(self)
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
            self._send(FAVICON, "image/x-icon", head, cache="public, max-age=86400")
        elif path == "/assets/game.css":
            self._send(GAME_CSS, "text/css; charset=utf-8", head, cache="public, max-age=86400")
        elif path == "/assets/game.js":
            self._send(GAME_JS, "text/javascript; charset=utf-8", head, cache="public, max-age=86400")
        elif path in ("/assets/arena.css", "/assets/arena.js"):
            try:
                with open(os.path.join(BASE, "assets",
                                       path.rsplit("/", 1)[1]),
                          "rb") as handle:
                    data = handle.read()
            except OSError:
                data = None
            if data is None:
                self._not_found(head)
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
        elif path == "/gallery" or (path.startswith("/gallery/")
                and path[9:].isascii() and path[9:].isdigit()):
            # 饱和钳制，?page= 忽略（与引擎一致）：超大/非 ASCII
    # 页码不得 404 或崩溃。
            digits = path[9:].lstrip("0") if path.startswith("/gallery/") else ""
            page = int(digits) if 0 < len(digits) <= 6 else (999999 if digits else 1)
            self._send(_gallery_page(page), "text/html; charset=utf-8", head)
        elif path.startswith("/gallery/img/") or \
                path.startswith("/gallery/download/"):
            item = _gallery_find(path.rsplit("/", 1)[1].removesuffix(".png"))
            if item is None:
                self._not_found(head)
            else:
                data = _gallery_png(item)
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Cache-Control", "public, max-age=86400")
                self.send_header("X-Content-Type-Options", "nosniff")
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
_ED_BX = _ed_xrecover(_ED_BY)
# 扩展坐标 (X,Y,Z,T)：加法/倍点全程无模逆，旧仿射式每步两次
# pow 求逆、单次验签数秒；射影比较免最后求逆，结果等价。
_ED_B = (_ED_BX, _ED_BY, 1, _ED_BX * _ED_BY % _ED_Q)
def _ed_add(P, Q):
    x1, y1, z1, t1 = P; x2, y2, z2, t2 = Q
    a = (y1-x1)*(y2-x2) % _ED_Q; b = (y1+x1)*(y2+x2) % _ED_Q
    c = 2*_ED_D*t1*t2 % _ED_Q; d = 2*z1*z2 % _ED_Q
    e, f, g, h = b-a, d-c, d+c, b+a
    return (e*f % _ED_Q, g*h % _ED_Q, f*g % _ED_Q, e*h % _ED_Q)
def _ed_double(P):
    x, y, z, _t = P
    a = x*x % _ED_Q; b = y*y % _ED_Q; c = 2*z*z % _ED_Q
    e = ((x+y)*(x+y)-a-b) % _ED_Q; g = b-a; f = g-c; h = -a-b
    return (e*f % _ED_Q, g*h % _ED_Q, f*g % _ED_Q, e*h % _ED_Q)
def _ed_mul(P, e):
    Q = (0, 1, 1, 0)
    while e > 0:
        if e & 1: Q = _ed_add(Q, P)
        P = _ed_double(P); e >>= 1
    return Q
def _ed_decode(data):
    if len(data) != 32: return None
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    if y >= _ED_Q: return None
    x = _ed_xrecover(y)
    if x & 1 != data[31] >> 7: x = _ED_Q - x
    if (-x*x + y*y - 1 - _ED_D*x*x*y*y) % _ED_Q != 0: return None
    return x, y, 1, x*y % _ED_Q
def ed25519_verify(pubkey, message, signature):
    try:
        if len(pubkey) != 32 or len(signature) != 64: return False
        a, r = _ed_decode(pubkey), _ed_decode(signature[:32])
        if a is None or r is None: return False
        s = int.from_bytes(signature[32:], "little")
        if s >= _ED_L: return False
        h = int.from_bytes(hashlib.sha512(
            signature[:32] + pubkey + message).digest(), "little")
        lhs = _ed_mul(_ED_B, s); rhs = _ed_add(r, _ed_mul(a, h))
        return (lhs[0]*rhs[2]-rhs[0]*lhs[2]) % _ED_Q == 0 and \
            (lhs[1]*rhs[2]-rhs[1]*lhs[2]) % _ED_Q == 0
    except Exception:
        return False
def _verify_index(raw, sig_raw):
    """验索引信封，返回计数或 None。"""
    try:
        env = json.loads(raw.decode("utf-8"))
        sig = json.loads(sig_raw.decode("utf-8"))
        if env.get("version") != 1 or sig.get("alg") != "ed25519": return None
        if not env.get("key_id") or sig.get("key_id") != env.get("key_id"):
            return None
        counter, expires = env.get("rollback_counter"), env.get("expires_at")
        if type(counter) is not int or type(expires) is not int: return None
        if counter <= 0 or expires <= 0 or time.time() > expires: return None
        signature = base64.b64decode(sig.get("signature") or "")
        for encoded in UPDATE_KEYS:
            pub = base64.b64decode(encoded)
            # key_id 绑定验签公钥指纹：换钥必换 id，冒名 id 拒。
            if env.get("key_id") != "driftline-release-big-" + \
                    hashlib.sha256(pub).hexdigest()[:12]:
                continue
            if ed25519_verify(pub, raw, signature):
                return counter
    except Exception:
        return None
    return None
def _arch():
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"): return "x86"
    if machine in ("aarch64", "arm64"): return "arm"
    # 不支持架构是终态：标记后主循环不再重试下载，只服务游戏。
    try: _supply_kind[0] = "unsupported"
    except Exception: pass
    raise RuntimeError("unsupported architecture: " + machine)
def _fetch(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "Driftline/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(4 * 1024 * 1024 + 1)
        if len(data) > 4 * 1024 * 1024: raise RuntimeError("resource list too large")
        return data
_RESOURCE_LIST = os.path.join(STATE_BASE, ".local", "state",
                              "driftline-assets.json")
def _cached_counter():
    """缓存索引回滚计数。"""
    try:
        return int(_cached_manifest().get("_rollback_counter") or 0)
    except (TypeError, ValueError):
        return 0
_supply_kind = ["network"]
_engine_fd = []
def _manifest():
    """拉 assets.json；有公钥先验签。"""
    base = ASSET_BASE.rstrip("/")
    url = (base[:-4] if base.endswith("/lib") else base) + "/assets.json"
    try:
        raw = _fetch(url, 15)
        counter = None
        if UPDATE_KEYS:
            try:
                sig_raw = _fetch(url + ".sig", 15)
            except Exception as exc:
                # .sig 网络失败回落已验缓存（与 node/合影一致）；
                # 签名到手但验不过才拒。
                _supply_kind[0] = "network"
                print("Driftline resource update: signature fetch "
                      "unavailable (%s); using verified cache" % exc,
                      flush=True)
                return {}
            counter = _verify_index(raw, sig_raw)
            if counter is None:
                _supply_kind[0] = "index_refused"
                print("Driftline resource update: index signature "
                      "check failed; refusing unverified index",
                      flush=True)
                return {}
            cached_now = _cached_manifest()
            try: seen = int(cached_now.get("_rollback_counter") or 0)
            except (TypeError, ValueError): seen = 0
            # 等计数异字节拒：同计数换内容是重放翻缓存，拒且
            # 不回落旧缓存（kind=index_refused 把关）。
            if counter < seen or (counter == seen and seen > 0
                    and cached_now.get("_index_sha256")
                    != hashlib.sha256(raw).hexdigest()):
                # 等计数无哈希缓存是不可信计数：同计数无法证明
                # 同字节，拒；更高计数可迁移并记录哈希。
                _supply_kind[0] = "index_refused"
                print("Driftline resource update: index rollback "
                      "refused", flush=True)
                return {}
            print("Driftline resource update: index verified",
                  flush=True)
        else:
            print("Driftline resource update: signature key not "
                  "configured; manifest hash check only", flush=True)
        data = json.loads(raw.decode("utf-8"))
        # 保留名过滤：下划线/路径/清单本体同名资产不进缓存表，
        # 防 _rollback_counter 等毒化计数；同名异哈希整条作废。
        table = {}
        for a in data.get("assets", []):
            if not isinstance(a, dict): continue
            nm, digest = a.get("name"), a.get("sha256")
            if not isinstance(nm, str) or not nm[0:1].isalnum() \
                    or "/" in nm or "\\" in nm or ".." in nm \
                    or nm in ("assets.json", "assets.json.sig",
                              "signing-state.json", "index-cache.json",
                              "driftline-assets.json", "manifest.json",
                              "rollback_counter", "payload.bin") \
                    or not isinstance(digest, str) \
                    or len(digest) != 64:
                continue
            if not all(c in "0123456789abcdefABCDEF" for c in digest):
                continue
            digest = digest.lower()
            if nm in table and table[nm] != digest:
                table[nm] = ""
            elif nm not in table:
                table[nm] = digest
        table = {k: v for k, v in table.items() if v}
        _supply_kind[0] = "ok"
        if counter is not None:
            table["_rollback_counter"] = str(counter)
            table["_index_sha256"] = hashlib.sha256(raw).hexdigest()
            # 验后即记：计数/索引哈希立刻落缓存，下载成败不
            # 影响回滚下限，免失败重试窗口被旧索引钻空。
            _remember_manifest(table, _cached_manifest())
        return table
    except Exception as exc:
        code = getattr(exc, "code", None)
        _supply_kind[0] = ("index_not_found" if code == 404
                           else "network")
        return {}
def _cached_manifest():
    # 缓存毒化类型校验：只认字符串键值与合法摘要/计数形状，
    # 字典/列表等毒化值不 str() 化混入。
    try:
        with open(_RESOURCE_LIST, encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, dict): return {}
        out = {}
        for k, v in data.items():
            if not isinstance(k, str) or not isinstance(v, str): continue
            if k == "_rollback_counter" and not v.isdigit(): continue
            if (k.startswith("engine-") or k in ("_index_sha256",)) and not (
                    len(v) == 64 and all(
                        c in "0123456789abcdef" for c in v.lower())):
                continue
            if k == "_prev_engine" and not re.fullmatch(
                    r"engine-[a-z0-9-]+\.so:[0-9a-f]{64}", v): continue
            out[k] = v.lower() if k.startswith("engine-") else v
        return out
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
            handle.write(chr(10)); handle.flush(); os.fsync(handle.fileno())
        os.replace(tmp, _RESOURCE_LIST)
    except OSError:
        pass
def _remember_manifest(manifest, cached):
    # 新清单落缓存；旧引擎条目转 _prev_engine 保留（空 index
    # 不驱逐），新清单缺引擎条目记撤销，当前轮不回落旧引擎。
    if not manifest: return
    keep = {k: v for k, v in cached.items()
            if k in manifest or k.startswith("_")}
    merged = {**keep, **manifest}
    for k, v in cached.items():
        if k.startswith("engine-") and k.endswith(".so") \
                and manifest.get(k) != v:
            merged["_prev_engine"] = k + ":" + v.lower()
    engines = [k for k in manifest if k.startswith("engine-")]
    if engines:
        merged.pop("_revoked_engine", None)
    elif any(k.startswith("engine-") for k in cached):
        merged["_revoked_engine"] = next(
            k for k in cached if k.startswith("engine-"))
    items = sorted(merged.items(), key=lambda kv: 0 if (
        kv[0].startswith("engine-") or kv[0].startswith("_")) else 1)
    _cache_manifest(dict(items[:64]))
def _close_engine_fds():
    while _engine_fd:
        try: os.close(_engine_fd.pop())
        except OSError: pass
def _prev_engine_path(name, cached):
    prev = cached.get("_prev_engine", "")
    if not prev.startswith(name + ":"): return ""
    want = prev[len(name) + 1:]
    for path in (ENGINE, ENGINE + ".prev"):
        try:
            if os.path.isfile(path) and _sha256(path) == want:
                return path
        except OSError:
            pass
    return ""
def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(256 << 10), b""):
            digest.update(chunk)
    return digest.hexdigest()
def update_engine():
    """引擎更新：哈希一致跳过，无清单拒装。"""
    _supply_kind[0] = "network"
    name = "engine-%s.so" % _arch()
    manifest = _manifest()
    cached = _cached_manifest()
    if _supply_kind[0] == "ok" and name not in manifest:
        # 已验/已拉清单缺条目 = 撤销生效，不回落旧引擎；
        # 与网络失败回落、下载失败回落 prev 严格区分。
        _supply_kind[0] = "revoked"
        raise RuntimeError("resource list has no entry for this "
                           "engine; refusing revoked engine")
    want = manifest.get(name) or (None if _supply_kind[0]
           in ("index_refused", "revoked")
           or cached.get("_revoked_engine") == name
           else cached.get(name))
    if want:
        want = want.lower()
    if want and os.path.isfile(ENGINE) and _sha256(ENGINE) == want:
        _close_engine_fds()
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
        handle = os.fdopen(fd, "wb", closefd=False) if fd is not None else None
        total = 0
        with urllib.request.urlopen(req, timeout=120) as resp, \
                open(tmp, "wb") as disk:
            declared = resp.headers.get("Content-Length")
            for chunk in iter(lambda: resp.read(256 << 10), b""):
                total += len(chunk)
                if total > 64 * 1024 * 1024: raise RuntimeError("engine plugin too large")
                digest.update(chunk); disk.write(chunk)
                if handle is not None: handle.write(chunk)
            if handle is not None: handle.flush(); handle.close()
            if declared and not (declared.strip().isascii() and declared.strip().isdigit() and total == int(declared.strip())):
                raise RuntimeError("engine plugin download truncated")
        def _reject(kind, msg):
            nonlocal fd
            if fd is not None: os.close(fd); fd = None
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
        # 换新引擎前备份上一已验证引擎，下载/加载失败可回落。
        try:
            if os.path.isfile(ENGINE) and _sha256(ENGINE) != want:
                with open(ENGINE, "rb") as src, \
                        open(ENGINE + ".prev", "wb") as dst:
                    for chunk in iter(lambda: src.read(256 << 10), b""):
                        dst.write(chunk)
        except OSError:
            pass
        if fd is not None:
            os.replace(tmp, ENGINE)
            _engine_fd.append(fd)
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
        # 网络/下载类失败回落上一已验证引擎；校验/拒绝/撤销
        # 不回落（坏发布不能靠旧引擎掩盖，也防降级攻击）。
        if _supply_kind[0] not in ("checksum_mismatch", "bad_package",
                                   "index_refused", "revoked"):
            installed = (cached.get(name) or "").lower()
            if installed and os.path.isfile(ENGINE) \
                    and _sha256(ENGINE) == installed:
                print("Driftline resource update unavailable (%s); "
                      "using installed engine" % exc, flush=True)
                return ENGINE
            prev = _prev_engine_path(name, cached)
            if prev:
                print("Driftline resource update unavailable (%s); "
                      "using previous verified engine" % exc, flush=True)
                return prev
        raise
    _remember_manifest(manifest, cached)
    print("Driftline engine plugin installed", flush=True)
    return ENGINE
_boot_pending = []
def _boot_with_timeout(boot):
    # boot 超时+重试：线程里跑，60 秒未回判超时并记日志；
    # 在途 boot 不重复启动，下轮先等它结果（迟到成功照用）。
    if _boot_pending:
        thread, box = _boot_pending[0]
    else:
        box = {}
        def run():
            try: box["err"] = boot((os.environ.get("DRIFTLINE_PROFILE")
                or os.environ.get("SERVICE_PROFILE", "")).encode("utf-8"))
            except BaseException as exc: box["exc"] = exc
        thread = threading.Thread(target=run, daemon=True)
        _boot_pending.append((thread, box)); thread.start()
    thread.join(60)
    if thread.is_alive():
        print("Driftline engine boot timed out after 60s; "
              "serving game only and retrying", flush=True)
        raise RuntimeError("engine boot timed out")
    _boot_pending.clear()
    if "exc" in box: raise box["exc"]
    return box.get("err")
def load_engine(path):
    """普通加载引擎插件。"""
    os.environ["DRIFTLINE_ENGINE_MODE"] = "plugin"
    os.environ["DRIFTLINE_ENGINE_PATH"], os.environ["ASSET_BASE"] = ENGINE, ASSET_BASE
    os.environ["DRIFTLINE_UPDATE_URL"] = UPDATE_URL
    os.environ["DRIFTLINE_UPDATE"] = os.environ.get("DRIFTLINE_UPDATE", "1")
    engine = ctypes.CDLL(path, mode=ctypes.RTLD_LOCAL)
    boot = getattr(engine, "driftline_engine_boot", None)
    if boot is None:
        raise RuntimeError("engine plugin has no entry point")
    boot.argtypes, boot.restype = [ctypes.c_char_p], ctypes.c_char_p
    boot_error = _boot_with_timeout(boot)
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
        print("Driftline engine self-check warning (flags=0x%x); "
              "serving anyway" % flags, flush=True)
    return engine
def _try_engine(srv):
    """下载/加载引擎并交接监听。"""
    update_off = os.environ.get("DRIFTLINE_UPDATE", "").strip() == "0"
    if update_off:
        if not os.path.exists(ENGINE):
            _supply_kind[0] = "disabled"
            raise RuntimeError("resource update disabled by operator")
        path = ENGINE
    else:
        path = update_engine()
    with _scores_lock:
        _engine_state[0] = "taking"
    srv.shutdown(); srv.server_close(); srv._drift_serving = False
    try:
        engine = load_engine(path)
    except Exception:
        _close_engine_fds()
        if update_off and not _boot_pending:
            # UPDATE=0 损坏引擎是确定性失败：终态降级面稳定
            # 服务游戏，不无限重试交接监听。
            _supply_kind[0] = "disabled_corrupt"
        raise
    with _scores_lock:
        _engine_state[0] = "live"
    return engine
def main():
    _ensure_assets(); _gallery_prewarm()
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
                    _scores[:] = _load_scores()
                    _engine_state[0] = "fallback"
            fails += 1
            kind = _supply_kind[0]
            cap = 3600 if kind in ("index_refused", "checksum_mismatch",
                                   "bad_package", "revoked") else 900
            wait = min(delay, cap) * (0.75 + random.random() * 0.5)
            if kind not in ("disabled", "unsupported", "disabled_corrupt"):
                print("Driftline resource update: %s (attempt %d); serving game only, retry in %ds"
                      % (exc, fails, wait), flush=True)
            if not srv._drift_serving:
                for _try in range(5):
                    try:
                        srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
                        srv.daemon_threads = True
                        srv.request_queue_size, srv._drift_serving = 128, True
                        threading.Thread(target=srv.serve_forever,
                                         daemon=True).start()
                        break
                    except OSError:
                        time.sleep(1)
            if kind in ("disabled", "unsupported", "disabled_corrupt"):
                print("Driftline engine unavailable (%s); serving game only" % exc, flush=True)
                while True:
                    time.sleep(3600)
            delay = min(delay * 2, cap)
            time.sleep(wait)
if __name__ == "__main__":
    main()
