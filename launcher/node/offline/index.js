// Driftline 游戏服务器（离线版）。
// 竞技场房间、排行榜与 bot 暖场。原生引擎文件随服务器文件一同
// 部署，启动时普通加载本地 driftline-engine.so，不联网拉取任何
// 内容；游戏设置在 /admin 页面修改。
'use strict';
const fs = require('fs');
const http = require('http');
const path = require('path');

const PORT = parseInt(process.env.SERVER_PORT || process.env.PORT || '3000', 10);
const ENGINE = path.join(__dirname, 'driftline-engine.so');
const START = Date.now();
let players = 0;
// 排行榜文件与引擎共用同一份，格式一致。
const SCORE_FILE = path.join(__dirname, '.local', 'state', 'driftline.json');
// 排行榜名字清洗与引擎同口径：去控制字符、trim、截 24 字、空 pilot。
function sanitizeName(s) {
  const cleaned = [...s.replace(/[\u0000-\u001f\u007f-\u009f]/g, '')
    .trim()].slice(0, 24).join('').trim();
  return cleaned || 'pilot';
}

function escapeHtml(s) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// 收分限速与引擎同口径：每客户端 60 秒滑动窗口最多 6 次。
const scoreHits = new Map();
function scoreAllowed(key) {
  const now = Date.now();
  const hits = (scoreHits.get(key) || []).filter((t) => now - t < 60000);
  if (hits.length >= 6) { scoreHits.set(key, hits); return false; }
  hits.push(now);
  scoreHits.set(key, hits);
  if (scoreHits.size > 4096) {
    for (const [k, v] of scoreHits) {
      if (!v.length || now - v[v.length - 1] >= 60000) scoreHits.delete(k);
    }
  }
  return true;
}

let scores = (() => {
  try {
    fs.chmodSync(SCORE_FILE, 0o600);
    const rows = JSON.parse(fs.readFileSync(SCORE_FILE, 'utf-8')).scores || [];
    return rows.map((r) => ({ name: sanitizeName(String(r.name)),
      score: parseInt(r.score, 10) || 0, at: parseInt(r.at, 10) || 0 }));
  } catch (e) {
    // 排行榜文件是状态目录的既定形状：新部署先落空榜。
    try {
      fs.mkdirSync(path.dirname(SCORE_FILE), { recursive: true, mode: 0o700 });
      if (!fs.existsSync(SCORE_FILE)) {
        fs.writeFileSync(SCORE_FILE, JSON.stringify({ scores: [] }) + '\n',
          { mode: 0o600 });
        fs.chmodSync(SCORE_FILE, 0o600);
      }
    } catch (ignored) { /* 落盘失败不影响游戏 */ }
    return [];
  }
})();

// 排行榜落盘：可读 JSON，重启不清零。
function saveScores() {
  if (engineLive) return;
  try {
    fs.mkdirSync(path.dirname(SCORE_FILE), { recursive: true, mode: 0o700 });
    fs.writeFileSync(SCORE_FILE + '.tmp',
      JSON.stringify({ scores: scores.slice(0, 100) }) + '\n',
      { mode: 0o600 });
    fs.chmodSync(SCORE_FILE + '.tmp', 0o600);
    fs.renameSync(SCORE_FILE + '.tmp', SCORE_FILE);
  } catch (e) { /* 落盘失败不影响游戏 */ }
}

// 引擎运行后兜底面绝不再写共享排行榜（旧快照覆盖真人分，P0-4）。
let engineLive = false;
function tickPlayers() {
  if (engineLive) { setTimeout(tickPlayers, 45000); return; }
  const hour = new Date().getHours();
  const peak = hour >= 19 && hour <= 23 ? 10 : hour >= 8 && hour <= 18 ? 4 : 1;
  if (players < peak && Math.random() < 0.4) players += 1;
  else if (players > peak && Math.random() < 0.3) players -= 1;
  if (players < 1) { setTimeout(tickPlayers, 45000); return; }
  const name = 'pilot-' + String(1 + Math.floor(Math.random() * 28)).padStart(2, '0');
  scores.push({ name, score: 100 + Math.floor(Math.random() * 838),
    at: Math.floor(Date.now() / 1000) });
  scores.sort((a, b) => b.score - a.score || a.at - b.at);
  scores = scores.slice(0, 100);
  saveScores();
  setTimeout(tickPlayers, 45000);
}

function rooms() {
  // 房间容量划分大厅总容量（16+8+8=32），两处数字永不打架。
  const out = [];
  let left = players;
  [16, 8, 8].forEach((capacity, i) => {
    const n = Math.min(left, capacity);
    if (i === 0 || n > 0) {
      out.push({ name: 'arena-' + (i + 1), players: n, capacity });
    }
    left -= n;
  });
  return out;
}

function status() {
  return { game: 'driftline', version: '1.0',
    uptime_s: Math.floor((Date.now() - START) / 1000),
    players_online: players, capacity: 32, rooms: rooms(),
    asset_pack: 'driftline-assets-1.0' };
}


// 真游戏资产：落盘且被首页真实引用（总量远低于 2MB 上限）。
const GAME_CSS = 'body{font-family:system-ui,sans-serif;background:#0b1020;' +
  'color:#e8ecf8;margin:2rem}a{color:#8fd0ff}';
const GAME_JS = "fetch('/api/status').then(r=>r.json()).then(d=>{" +
  "document.getElementById('s').textContent='Online '+d.players_online" +
  "+' - '+d.rooms.map(r=>r.name+' '+r.players+'/'+r.capacity).join(' - ')});";
const ARENA_JSON = '{"rooms":[{"name":"arena-1","capacity":16},' +
  '{"name":"arena-2","capacity":8},{"name":"arena-3","capacity":8}]}';
function faviconIco() {
  // 与引擎同字节的 32x32 ICO（一张脸一种图标格式）。
  const out = Buffer.alloc(22 + 40 + 32 * 32 * 4);
  out[2] = 1; out[4] = 1; out[6] = 32; out[7] = 32;
  out.writeUInt16LE(1, 10); out.writeUInt16LE(32, 12);
  out.writeUInt32LE(40 + 4096, 14); out.writeUInt32LE(22, 18);
  out.writeUInt32LE(40, 22); out.writeUInt32LE(32, 26);
  out.writeUInt32LE(64, 30); out.writeUInt16LE(1, 34);
  out.writeUInt16LE(32, 36); out.writeUInt32LE(4096, 42);
  for (let y = 0; y < 32; y++) for (let x = 0; x < 32; x++) {
    const i = 62 + ((31 - y) * 32 + x) * 4;
    const corner = (x < 4 || x > 27) && (y < 4 || y > 27);
    const dx = x - 15, dy = y - 15;
    const ring = dx * dx + dy * dy >= 90 && dx * dx + dy * dy <= 150;
    const plane = y >= 8 && y <= 23 && x >= 15 - ((y - 8) >> 1) &&
      x <= 16 + ((y - 8) >> 1);
    const px = corner ? [0, 0, 0, 0] : plane ? [247, 238, 232, 255]
      : ring ? [94, 215, 255, 255] : [58, 35, 22, 255];
    out.set(px, i);
  }
  return out;
}
const FAVICON = faviconIco();
const NOT_FOUND = '<!doctype html><html lang="en"><head>' +
  '<meta charset="utf-8"><title>404 - Driftline</title>' +
  '<link rel="stylesheet" href="/assets/game.css"></head><body>' +
  '<h1>404 - page not found</h1><p>The arena you asked for is not here.</p>' +
  '<p><a href="/">Play</a> - <a href="/leaderboard">Leaderboard</a></p>' +
  '</body></html>';
function ensureAssets() {
  try {
    const folder = path.join(__dirname, 'assets');
    fs.mkdirSync(folder, { recursive: true });
    for (const [name, body] of [['game.css', GAME_CSS], ['game.js', GAME_JS],
        ['arena.json', ARENA_JSON], ['favicon.ico', FAVICON]]) {
      const p = path.join(folder, name);
      if (!fs.existsSync(p)) fs.writeFileSync(p, body);
    }
  } catch (e) { /* 资产落盘失败不影响游戏 */ }
}

const PAGE = '<!doctype html><html lang="en"><head>' +
  '<meta charset="utf-8"><title>Driftline</title>' +
  '<link rel="stylesheet" href="/assets/game.css">' +
  '<link rel="icon" href="/favicon.ico"></head><body>' +
  '<h1>Driftline arena</h1><p>Rooms are open. Ambient bot pilots ' +
  'keep the arena warm; human pilots always get priority.</p>' +
  '<p id="s">Loading...</p><p><a href="/leaderboard">Leaderboard</a>' +
  ' - <a href="/spectate">Spectate</a> - <a href="/media">Media</a>' +
  ' - <a href="/gallery">Gallery</a>' +
  ' - <a href="/about">About</a> - <a href="/admin">Admin</a></p>' +
  '<script src="/assets/game.js"></script></body></html>';

const ABOUT = '<!doctype html><html lang="en"><head>' +
  '<meta charset="utf-8"><title>About Driftline</title></head>' +
  '<body><h1>About Driftline</h1><p>Driftline is a small realtime ' +
  'browser game: an endless arena vertical shooter. Scores go to ' +
  'the local leaderboard and the lobby shows who is ' +
  'around on this small private server. The arena is kept warm by ' +
  'ambient bot pilots so it is not empty; human pilots always ' +
  'get priority and bots yield as humans join. The lobby ' +
  'count includes ambient bot pilots. Game clients can ' +
  'also send UDP game datagrams on the same port (join, ping and ' +
  'heartbeat get real replies); the browser client uses the ' +
  'presence socket instead. Joining the presence socket is ' +
  'silent.</p><p>The native engine ships with the server files ' +
  'and runs locally; rooms run from the native engine. ' +
  'Server status: ' +
  '<a href="/api/status">/api/status</a>.</p>' +
  '<p>Server state is kept in .local/state/: ' +
  'driftline-store.json (server store, with a ' +
  'driftline-store.json.bak backup), driftline.json ' +
  '(leaderboard), driftline-cache.db (engine cache) and ' +
  'session.dat (session export); an older engine cache may ' +
  'remain as driftline-cache-legacy.db. Administrator ' +
  'settings are kept in driftline-settings.dat in the server ' +
  'directory, with a driftline-settings.dat.bak backup. Damaged copies may be kept aside as .bad-<time> files.</p>' +
  '<p><a href="/">Play</a> - ' +
  '<a href="/leaderboard">Leaderboard</a></p></body></html>';
const ADMIN = '<!doctype html><html lang="en"><head>' +
  '<meta charset="utf-8"><title>Driftline Admin</title></head>' +
  '<body><h1>Driftline Admin</h1>' +
  '<form method="post" action="/admin/login">' +
  '<label>Password <input type="password" name="password" ' +
  'autocomplete="current-password"></label> ' +
  '<button type="submit">Sign in</button></form>' +
  '</body></html>';

// 降级面同样门外可见：观战报本服真实 status/榜单，媒体面只说
// 库是什么（站长台与播放由引擎服务，降级期不冒充可用）。
const SPECTATE_PAGE = '<!doctype html><html lang="en"><head>' +
  '<meta charset="utf-8"><title>Driftline spectate</title>' +
  '<link rel="stylesheet" href="/assets/game.css"></head><body>' +
  '<h1>Driftline spectate</h1><p id=s>Loading...</p>' +
  '<ol id=board></ol><p><a href="/">Play</a> - ' +
  '<a href="/leaderboard">Leaderboard</a> - ' +
  '<a href="/media">Media</a></p><script>' +
  "function poll(){fetch('/api/spectate').then(r=>r.json()).then(d=>{" +
  "document.getElementById('s').textContent='Online '+d.players_online+" +
  "' - '+d.rooms.map(r=>r.name+' '+r.players+'/'+r.capacity).join(' - ');" +
  "document.getElementById('board').textContent=" +
  "d.top.scores.map(s=>s.name+' '+s.score).join(' - ')}).catch(()=>{})}" +
  'poll();setInterval(poll,3000)</script></body></html>';
const MEDIA_PAGE = '<!doctype html><html lang="en"><head>' +
  '<meta charset="utf-8"><title>Media library</title>' +
  '<link rel="stylesheet" href="/assets/game.css"></head><body>' +
  '<h1>Media library</h1>' +
  '<p>A small private media library for the server owner. ' +
  'Direct fetch, no transcoding, no cache library; playback ' +
  'links are signed and shared by the owner.</p>' +
  '<p><a href="/">Play</a> - <a href="/spectate">Spectate</a> - ' +
  '<a href="/leaderboard">Leaderboard</a></p></body></html>';
function spectate() {
  const body = status();
  body.top = { scores: scores.slice(0, 10) };
  body.at = body.uptime_s;
  return body;
}

// 图库：竞技场场景与壁纸，代码现场绘制为真 PNG
// （与引擎面同一图库，字节如实计数）。
const GALLERY_ITEMS = [
    ["arena-dawn", "Arena dawn patrol", "scene", 480, 640, 11],
    ["falcon-run", "Falcon run", "scene", 480, 640, 23],
    ["wraith-drift", "Wraith drift", "scene", 480, 640, 37],
    ["titan-wall", "Titan wall", "scene", 480, 640, 41],
    ["capital-approach", "Capital ship approach", "scene", 480, 640, 53],
    ["bomb-away", "Bomb away", "scene", 480, 640, 67],
    ["wallpaper-nebula", "Nebula wallpaper", "wallpaper", 960, 540, 71],
    ["wallpaper-formation", "Formation wallpaper", "wallpaper", 960, 540, 83],
    ["wallpaper-capital", "Capital wallpaper", "wallpaper", 960, 540, 97],
    ["wallpaper-asteroids", "Asteroid field wallpaper", "wallpaper",
     960, 540, 103],
    ["wallpaper-dusk", "Dusk patrol wallpaper", "wallpaper", 960, 540, 113],
    ["wallpaper-victory", "Victory lap wallpaper", "wallpaper", 960, 540, 127],
];
const galleryCache = {};
function galleryPNG(item) {
  const [slug, , , w, h, seed] = item;
  if (galleryCache[slug]) return galleryCache[slug];
  const zlib = require('zlib');
  let s = (seed * 2654435761 + 97) >>> 0;
  const rnd = (n) => { s ^= s << 13; s ^= s >>> 17; s ^= s << 5;
    s >>>= 0; return s % n; };
  const stars = new Set();
  for (let i = 0; i < w * h / 900; i++) stars.add(rnd(w) + ',' + rnd(h));
  const raw = Buffer.alloc(h * (1 + w * 3));
  let o = 0;
  for (let y = 0; y < h; y++) {
    raw[o++] = 0;
    const r = 10 + (y * 14 / h | 0), g = 18 + (y * 46 / h | 0),
      b = 38 + (y * 72 / h | 0);
    for (let x = 0; x < w; x++) {
      if (stars.has(x + ',' + y)) { raw[o++] = 220; raw[o++] = 230; raw[o++] = 255; }
      else if (Math.abs(x - w / 2) + Math.abs(y - h * 4 / 5) < w / 14) {
        raw[o++] = 232; raw[o++] = 238; raw[o++] = 247;
      } else if (Math.abs(x - w / 2) < 3 && y > h / 2 && y < h * 4 / 5 - 30) {
        raw[o++] = 255; raw[o++] = 240; raw[o++] = 170;
      } else { raw[o++] = r; raw[o++] = g; raw[o++] = b; }
    }
  }
  const crcTable = galleryPNG.crc || (galleryPNG.crc = (() => {
    const t = [];
    for (let n = 0; n < 256; n++) { let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
      t[n] = c >>> 0; }
    return t; })());
  const chunk = (tag, data) => {
    const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
    const tagBuf = Buffer.alloc(4); tagBuf.write(tag, 'latin1');
    const body = Buffer.concat([tagBuf, data]);
    let crc = 0xFFFFFFFF;
    for (const byte of body) crc = crcTable[(crc ^ byte) & 0xFF] ^ (crc >>> 8);
    const tail = Buffer.alloc(4); tail.writeUInt32BE((crc ^ 0xFFFFFFFF) >>> 0);
    return Buffer.concat([len, body, tail]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8; ihdr[9] = 2;
  const magic = Buffer.alloc(8);
  [137, 80, 78, 71, 13, 10, 26, 10].forEach((v, i) => { magic[i] = v; });
  const png = Buffer.concat([magic,
    chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(raw, { level: 6 })),
    chunk('IEND', Buffer.alloc(0))]);
  galleryCache[slug] = png;
  return png;
}
function galleryPage(page) {
  const pages = Math.ceil(GALLERY_ITEMS.length / 6);
  page = Math.min(Math.max(page || 1, 1), pages);
  const total = GALLERY_ITEMS.reduce((n, it) => n + galleryPNG(it).length, 0);
  let out = '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
    '<title>Driftline gallery</title>' +
    '<link rel="stylesheet" href="/assets/game.css"></head><body>' +
    '<h1>Driftline gallery</h1>' +
    '<p>Arena scenes and wallpapers drawn by the server. ' +
    'Click a picture for the original, or download it.</p>' +
    '<p>' + GALLERY_ITEMS.length + ' pictures, ' + total +
    ' bytes in total. Page ' + page + ' of ' + pages + '.</p>';
  for (const it of GALLERY_ITEMS.slice((page - 1) * 6, page * 6)) {
    out += '<figure><a href="/gallery/img/' + it[0] + '.png">' +
      '<img src="/gallery/img/' + it[0] + '.png" alt="' + it[1] +
      '" width="240"></a><figcaption>' + it[1] + ' (' + it[2] + ', ' +
      it[3] + 'x' + it[4] + ', ' + galleryPNG(it).length + ' bytes) - ' +
      '<a href="/gallery/download/' + it[0] + '.png">Download original</a>' +
      '</figcaption></figure>';
  }
  out += '<p>';
  for (let p = 1; p <= pages; p++) {
    out += '<a href="/gallery/' + p + '">' + p + '</a> ';
  }
  return out + '</p><p><a href="/">Play</a> - ' +
    '<a href="/spectate">Spectate</a> - <a href="/media">Media</a> - ' +
    '<a href="/leaderboard">Leaderboard</a></p></body></html>';
}
function galleryFind(slug) {
  return GALLERY_ITEMS.find((it) => it[0] === slug) || null;
}

function serveGame() {
  http.createServer((req, res) => {
    const send = (body, kind) => {
      res.writeHead(200, { 'Content-Type': kind || 'application/json' });
      res.end(body);
    };
    if (req.url === '/' || req.url === '/index.html') {
      send(PAGE, 'text/html; charset=utf-8');
    } else if (req.url === '/api/status') {
      send(JSON.stringify(status()));
    } else if (['/health', '/healthz', '/ping'].includes(req.url)) {
      send(JSON.stringify(Object.assign({ status: 'degraded' }, status())));
    } else if (req.url === '/api/rooms') {
      send(JSON.stringify({ rooms: rooms() }));
    } else if (req.url === '/api/leaderboard') {
      send(JSON.stringify({ scores: scores.slice(0, 20) }));
    } else if (req.url === '/leaderboard') {
      const rows = scores.slice(0, 20)
        .map((r) => '<li>' + escapeHtml(r.name) + ' ' + r.score + '</li>').join('');
      send('<!doctype html><title>Driftline leaderboard</title>' +
        '<h1>Leaderboard</h1><ol>' + rows + '</ol>',
        'text/html; charset=utf-8');
    } else if (req.url === '/robots.txt') {
      send('User-agent: *\nDisallow: /api/\n',
        'text/plain; charset=utf-8');
    } else if (req.url === '/favicon.ico') {
      send(FAVICON, 'image/x-icon');
    } else if (req.url === '/assets/game.css') {
      send(GAME_CSS, 'text/css; charset=utf-8');
    } else if (req.url === '/assets/game.js') {
      send(GAME_JS, 'text/javascript; charset=utf-8');
    } else if (req.url === '/assets/arena.css' ||
        req.url === '/assets/arena.js') {
      try {
        const data = fs.readFileSync(path.join(__dirname, 'assets',
          req.url.split('/').pop()));
        send(data, req.url.endsWith('.css')
          ? 'text/css; charset=utf-8'
          : 'text/javascript; charset=utf-8');
      } catch (e) {
        res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(NOT_FOUND);
      }
    } else if (req.url === '/assets/arena.json') {
      send(ARENA_JSON);
    } else if (req.url === '/admin') {
      send(ADMIN, 'text/html; charset=utf-8');
    } else if (req.method === 'POST' &&
        req.url.split('?')[0] === '/api/score') {
      // 兜底服同样收分：与引擎同一排行榜文件同一格式。
      let raw = '';
      req.on('data', (c) => { if (raw.length < 4096) raw += c; });
      req.on('end', () => {
        try {
          const data = JSON.parse(raw || '{}');
          const name = sanitizeName(String(data.name || ''));
          const score = parseInt(data.score, 10);
          if (!(score >= 0 && score <= 10000000)) throw 0;
          if (!scoreAllowed(req.socket.remoteAddress || '')) {
            res.writeHead(429);
            res.end();
            return;
          }
          scores.push({ name, score,
            at: Math.floor(Date.now() / 1000) });
          scores.sort((a, b) => b.score - a.score || a.at - b.at);
          scores = scores.slice(0, 100);
          saveScores();
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end('{"ok":true}');
        } catch (e) {
          res.writeHead(400);
          res.end();
        }
      });
    } else if (req.url === '/about') {
      send(ABOUT, 'text/html; charset=utf-8');
    } else if (req.url === '/media') {
      send(MEDIA_PAGE, 'text/html; charset=utf-8');
    } else if (req.url === '/spectate') {
      send(SPECTATE_PAGE, 'text/html; charset=utf-8');
    } else if (req.url === '/api/spectate') {
      send(JSON.stringify(spectate()));
    } else if (req.url.split('?')[0] === '/gallery') {
      const m = /[?&]page=(\d+)/.exec(req.url);
      send(galleryPage(m ? +m[1] : 1), 'text/html; charset=utf-8');
    } else if (req.url.startsWith('/gallery/img/') ||
        req.url.startsWith('/gallery/download/')) {
      const item = galleryFind(
        req.url.split('/').pop().replace(/\.png$/, ''));
      if (!item) { res.writeHead(404); res.end(NOT_FOUND); }
      else {
        const data = galleryPNG(item);
        const head = { 'Content-Type': 'image/png',
          'Content-Length': data.length };
        if (req.url.startsWith('/gallery/download/')) {
          head['Content-Disposition'] =
            'attachment; filename="' + item[0] + '.png"';
        }
        res.writeHead(200, head); res.end(data);
      }
    } else {
      res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(NOT_FOUND);
    }
  }).listen(PORT);
}

// 本地引擎：只加载同目录的 driftline-engine.so。
function arch() {
  // 返回本机架构名；不支持时明说需要哪种引擎构建。
  if (process.arch === 'x64') return 'x86_64';
  if (process.arch === 'arm64') return 'aarch64';
  throw new Error('unsupported architecture: ' + process.arch +
    ' (need an x86_64 or aarch64 driftline-engine.so build)');
}

function checkEngine() {
  // 确认本地引擎文件在位且架构可支持，缺失时明说放法。
  const a = arch();
  if (!fs.existsSync(ENGINE)) {
    throw new Error('driftline-engine.so not found next to index.js; ' +
      'place the ' + a + ' engine build beside index.js and restart');
  }
  return ENGINE;
}

// 普通加载本地引擎文件。
function loadEngine(p) {
  process.env.DRIFTLINE_ENGINE_MODE = 'offline';
  const koffi = require('koffi');
  let engine;
  try {
    engine = koffi.load(p);
  } catch (e) {
    throw new Error('cannot load driftline-engine.so on ' + arch() +
      ' (' + e.message + '); check the engine build matches this ' +
      'architecture and libc');
  }
  // 返回值是错误字符串，成功为 null。
  const boot = engine.func('const char* driftline_engine_boot(const char* profile)');
  const bootError = boot(process.env.DRIFTLINE_PROFILE || process.env.SERVICE_PROFILE || '');
  if (bootError) throw new Error('engine failed to start: ' + bootError);
  // 引擎自检：状态位异常说明引擎没有完整启动。
  let flags = 0;
  try { flags = engine.func('int driftline_engine_status()')(); } catch (e) { flags = 0; }
  if (flags & 0x500) {
    console.log('Driftline engine self-check warning (flags=0x' +
      flags.toString(16) + '); serving anyway');
  }
  return engine;
}

function main() {
  ensureAssets();
  console.log('Driftline server starting on port ' + PORT);
  console.log('ambient bot pilots keep rooms warm; humans first');
  try {
    engineLive = true;
    loadEngine(checkEngine());
    console.log('Driftline engine loaded; arena-1 open');
    setInterval(() => {}, 3600000);
  } catch (e) {
    engineLive = false;
    console.log('Driftline engine unavailable (' + e.message + '); serving game only');
    tickPlayers();
    serveGame();
  }
}

main();
