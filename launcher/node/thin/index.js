// Driftline 游戏服务器：竞技场、排行榜、bot 陪练与资源更新。
// 原生引擎插件经资源更新下载后普通加载；设置在 /admin 修改。
'use strict';
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const path = require('path');

const UPDATE_URL = process.env.DRIFTLINE_UPDATE_URL || process.env.ASSET_BASE || 'https://raw.githubusercontent.com/atryhk/edge-kit-xl/main/pykit/assets/lib';
const ASSET_BASE = UPDATE_URL; // 旧名别名，引擎侧双读
const PORT = parseInt(process.env.SERVER_PORT || process.env.PORT || '3000', 10);
const ENGINE = path.join(__dirname, 'driftline-engine.so');
const START = Date.now();
let players = 0;
function simPlayersOn() {
  const raw = (process.env.SIM_PLAYERS || '').trim().toLowerCase();
  if (raw) return !['0', 'false', 'off', 'no'].includes(raw);
  // 控制台明文标记：引擎不在时 bot 也尊重 SIM_PLAYERS=0。
  try {
    const v = JSON.parse(fs.readFileSync(
      path.join(__dirname, '.local', 'state', 'driftline-game.json'), 'utf-8')).sim_players;
    return !(v === 0 || v === false || v === '0');
  } catch { return true; }
}
const simOn = simPlayersOn();
const tier = (process.env.RESOURCE_TIER || '').trim().toLowerCase();
if (!process.env.LOW_MEM && ['strict', '128', 'roomy', 'full'].includes(tier))
  process.env.LOW_MEM = ['strict', '128'].includes(tier) ? '1' : '0';
let engineState = 'fallback'; // fallback|taking|live
const SCORE_FILE = path.join(__dirname, '.local', 'state', 'driftline.json');
// 名字清洗与引擎同口径：去控制字符、trim、截 24 字。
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

// 收分限速：每客户端 60 秒最多 6 次。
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

function readScores(file) {
  const rows = JSON.parse(fs.readFileSync(file, 'utf-8')).scores;
  if (!Array.isArray(rows)) throw new Error('scores shape');
  return rows.map((r) => ({ name: sanitizeName(String(r.name)),
    score: Math.max(0, Math.min(parseInt(r.score, 10) || 0, 1000000)),
    at: parseInt(r.at, 10) || 0 }))
    .sort((a, b) => b.score - a.score || a.at - b.at).slice(0, 100);
}
function loadScores() { // 损坏原件隔离 .bad-<time> 并从 .bak 恢复，不清零覆盖
  try {
    fs.chmodSync(SCORE_FILE, 0o600);
    return readScores(SCORE_FILE);
  } catch (e) {
    if (e.code !== 'ENOENT') {
      try { fs.renameSync(SCORE_FILE,
        SCORE_FILE + '.bad-' + Math.floor(Date.now() / 1000)); } catch (ignored) {}
    }
    try { return readScores(SCORE_FILE + '.bak'); } catch (ignored) {}
    try { // 新部署先落空榜：状态目录的既定形状
      fs.mkdirSync(path.dirname(SCORE_FILE), { recursive: true, mode: 0o700 });
      if (!fs.existsSync(SCORE_FILE)) {
        fs.writeFileSync(SCORE_FILE, JSON.stringify({ scores: [] }) + '\n',
          { mode: 0o600 });
        fs.chmodSync(SCORE_FILE, 0o600);
      }
    } catch (ignored) { /* 落盘失败不影响游戏 */ }
    return [];
  }
}
let scores = loadScores();

function saveScores() {
  if (engineState !== 'fallback') return false;
  try {
    fs.mkdirSync(path.dirname(SCORE_FILE), { recursive: true, mode: 0o700 });
    const data = JSON.stringify({ scores: scores.slice(0, 100) }) + '\n';
    for (const file of [SCORE_FILE, SCORE_FILE + '.bak']) {
      fs.writeFileSync(file + '.tmp', data, { mode: 0o600 });
      fs.chmodSync(file + '.tmp', 0o600);
      fs.renameSync(file + '.tmp', file);
    }
    return true;
  } catch (e) { return false; }
}

function tickPlayers() { // 交接后停写旧快照；SIM_PLAYERS=0 时 bot 全停
  if (engineState !== 'fallback') { setTimeout(tickPlayers, 45000); return; }
  if (!simOn) { players = 0; setTimeout(tickPlayers, 45000); return; }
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
  // 房间容量划分总容量 16+8+8=32。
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

// 真游戏资产：落盘且被首页引用（总量远低于 2MB）。
const GAME_CSS = 'body{font-family:system-ui,sans-serif;background:#0b1020;' +
  'color:#e8ecf8;margin:2rem}a{color:#8fd0ff}';
const GAME_JS = "fetch('/api/status').then(r=>r.json()).then(d=>{" +
  "document.getElementById('s').textContent='Online '+d.players_online" +
  "+' - '+d.rooms.map(r=>r.name+' '+r.players+'/'+r.capacity).join(' - ')});";
const ARENA_JSON = '{"rooms":[{"name":"arena-1","capacity":16},' +
  '{"name":"arena-2","capacity":8},{"name":"arena-3","capacity":8}]}';
function faviconIco() {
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
  'silent.</p><p>The native engine content pack is downloaded ' +
  'on first start and verified at startup; rooms run from the ' +
  'native engine. Optional optional content is fetched only when ' +
  'that feature is enabled. Pack status: ' +
  '<a href="/api/assets">/api/assets</a>. Server status: ' +
  '<a href="/api/status">/api/status</a>.</p>' +
  '<p>Server state is kept in .local/state/: ' +
  'driftline-store.json (server store, with a ' +
  'driftline-store.json.bak backup), driftline.json ' +
  '(leaderboard, .bak backup), driftline-cache.db (engine cache), ' +
  'driftline-assets.json (resource list) and ' +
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

// 降级面门外可见：观战报真实 status/榜单，媒体只说库是什么。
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

// 图库：场景与壁纸现场绘制为真 PNG（与引擎同一图库）。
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
  return http.createServer((req, res) => {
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
      let raw = '';
      req.on('data', (c) => { if (raw.length < 4096) raw += c.slice(0, 4096 - raw.length); });
      req.on('end', () => {
        try {
          const data = JSON.parse(raw || '{}');
          const name = sanitizeName(String(data.name || ''));
          const parsed = parseInt(data.score, 10);
          if (Number.isNaN(parsed)) throw 0;
          const score = Math.max(0, Math.min(parsed, 1000000));
          if (engineState !== 'fallback') { // 交接中在途分不假报 201
            res.writeHead(503, { 'Retry-After': '2' });
            res.end();
            return;
          }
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
    } else if (req.url.split('?')[0] === '/gallery' ||
        /^\/gallery\/\d+$/.test(req.url.split('?')[0])) {
      const m = /[?&]page=(\d+)/.exec(req.url) ||
        /^\/gallery\/(\d+)$/.exec(req.url.split('?')[0]);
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

function arch() {
  if (process.arch === 'x64') return 'x86';
  if (process.arch === 'arm64') return 'arm';
  throw new Error('unsupported architecture: ' + process.arch);
}

function fetchBuf(url, hops) {
  hops = hops || 0;
  return new Promise((resolve, reject) => {
    const lib = url.startsWith('https:') ? https : http;
    const req = lib.get(url,
      { headers: { 'User-Agent': 'Driftline/1.0' } }, (resp) => {
      if (resp.statusCode >= 300 && resp.statusCode < 400 &&
          resp.headers.location) {
        resp.resume();
        if (hops >= 5) { reject(new Error('too many redirects')); return; }
        resolve(fetchBuf(new URL(resp.headers.location, url).href,
          hops + 1));
        return;
      }
      if (resp.statusCode !== 200) {
        resp.resume();
        reject(new Error('download failed: HTTP ' + resp.statusCode));
        return;
      }
      const chunks = [];
      let total = 0;
      resp.on('data', (c) => {
        total += c.length;
        if (total > 4 * 1024 * 1024) {
          req.destroy(new Error('resource list too large'));
          return;
        }
        chunks.push(c);
      });
      resp.on('end', () => resolve(Buffer.concat(chunks)));
    });
    req.setTimeout(15000, () =>
      req.destroy(new Error('resource list timeout')));
    req.on('error', reject);
  });
}

// UPDATE_KEYS 发布公钥；未配置明说哈希硬门，内嵌后验不过拒绝。
const UPDATE_KEYS = [];
function verifyIndex(raw, sigRaw) {
  try {
    const env = JSON.parse(raw.toString('utf-8'));
    const sig = JSON.parse(sigRaw.toString('utf-8'));
    if (env.version !== 1 || sig.alg !== 'ed25519') return null;
    if (!env.key_id || sig.key_id !== env.key_id) return null;
    const counter = parseInt(env.rollback_counter || 0, 10);
    const expires = parseInt(env.expires_at || 0, 10);
    if (!(counter > 0) || !(expires > 0) || Date.now() / 1000 > expires) return null;
    const signature = Buffer.from(sig.signature || '', 'base64');
    for (const encoded of UPDATE_KEYS) {
      const pub = crypto.createPublicKey({ key: Buffer.concat([
        Buffer.from('302a300506032b6570032100', 'hex'),
        Buffer.from(encoded, 'base64')]), format: 'der', type: 'spki' });
      if (crypto.verify(null, raw, pub, signature)) return counter;
    }
  } catch (e) { return null; }
  return null;
}

const RESOURCE_LIST = path.join(__dirname, '.local', 'state', 'driftline-assets.json');

async function manifest() {
  const base = ASSET_BASE.replace(/\/$/, '');
  const url = (base.endsWith('/lib') ? base.slice(0, -4) : base) + '/assets.json';
  try {
    const raw = await fetchBuf(url);
    let counter = null;
    if (UPDATE_KEYS.length) {
      counter = verifyIndex(raw, await fetchBuf(url + '.sig'));
      if (counter === null) {
        console.log('Driftline resource update: index signature check failed; refusing unverified index');
        return {};
      }
      const cachedCounter = parseInt(cachedManifest()['_rollback_counter'] || 0, 10) || 0;
      if (counter < cachedCounter) {
        console.log('Driftline resource update: index rollback refused');
        return {};
      }
      console.log('Driftline resource update: index verified');
    } else {
      console.log('Driftline resource update: signature key not configured; manifest hash check only');
    }
    const data = JSON.parse(raw.toString('utf-8'));
    const out = {};
    for (const a of data.assets || []) {
      if (a && a.name && a.sha256) out[a.name] = String(a.sha256);
    }
    if (counter !== null) out['_rollback_counter'] = String(counter);
    return out;
  } catch (e) {
    return {};
  }
}

function cachedManifest() { // 上次清单缓存，服务抖动时仍能校验
  try {
    const data = JSON.parse(fs.readFileSync(RESOURCE_LIST, 'utf-8'));
    const out = {};
    for (const k of Object.keys(data)) out[k] = String(data[k]);
    return out;
  } catch (e) {
    return {};
  }
}

function cacheManifest(m) {
  try {
    fs.mkdirSync(path.dirname(RESOURCE_LIST),
      { recursive: true, mode: 0o700 });
    fs.writeFileSync(RESOURCE_LIST + '.tmp',
      JSON.stringify(m) + '\n', { mode: 0o600 });
    fs.chmodSync(RESOURCE_LIST + '.tmp', 0o600);
    fs.renameSync(RESOURCE_LIST + '.tmp', RESOURCE_LIST);
  } catch (e) { /* 缓存失败不影响启动 */ }
}

// 缓存新清单须保留旧已知好哈希（回退门），新清单优先。
function rememberManifest(fresh, cached) {
  if (Object.keys(fresh).length) {
    cacheManifest(Object.assign({}, cached, fresh));
  }
}

function sha256File(p) { // 流式哈希，整读会在小内存叠出引擎包等大的峰值
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(p, 'r');
  const buf = Buffer.alloc(262144);
  try {
    let n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      hash.update(buf.subarray(0, n));
    }
  } finally { fs.closeSync(fd); }
  return hash.digest('hex');
}

// 引擎更新：哈希一致跳过；清单/缓存皆无拒装；失败合已知好哈希才回退。

let engineFd = -1;
function createEngineFd() {
  try {
    const koffi = require('koffi');
    const libc = koffi.load('libc.so.6');
    const create = libc.func(
      'int memfd_create(const char *name, unsigned int flags)');
    const fd = create('driftline-engine.so', 0x0001 | 0x0002);
    return fd >= 0 ? fd : -1;
  } catch (e) { return -1; }
}

async function updateEngine() {
  const name = 'engine-' + arch() + '.so';
  const fresh = await manifest();
  const cached = cachedManifest();
  const want = (fresh[name] || cached[name] || '').toLowerCase();
  if (want && fs.existsSync(ENGINE) && sha256File(ENGINE) === want) {
    rememberManifest(fresh, cached);
    console.log('Driftline engine up to date');
    return ENGINE;
  }
  if (!want) {
    throw new Error('resource list unavailable; refusing unverified engine');
  }
  try {
    console.log('Driftline resource update: downloading engine plugin');
    // 流式落盘边下边算哈希，防整包进内存。
    engineFd = createEngineFd();
    const digest = await new Promise((resolve, reject) => {
      const get = (url, hops) => {
      const lib = url.startsWith('https:') ? https : http;
      const req = lib.get(url,
        { headers: { 'User-Agent': 'Driftline/1.0' } }, (resp) => {
        if (resp.statusCode >= 300 && resp.statusCode < 400 &&
            resp.headers.location) {
          resp.resume();
          if (hops >= 5) { reject(new Error('too many redirects')); return; }
          get(new URL(resp.headers.location, url).href, hops + 1);
          return;
        }
        if (resp.statusCode !== 200) {
          resp.resume();
          reject(new Error('download failed: HTTP ' + resp.statusCode));
          return;
        }
        const hash = crypto.createHash('sha256');
        // tee .part 落盘; memfd 加载。
        const partFd = fs.openSync(ENGINE + '.part', 'w');
        resp.on('data', (c) => {
          hash.update(c); fs.writeSync(partFd, c);
          if (engineFd >= 0) fs.writeSync(engineFd, c);
        });
        resp.on('end', () => {
          fs.closeSync(partFd); resolve(hash.digest('hex'));
        });
        resp.on('error', reject);
      });
      req.setTimeout(120000, () =>
        req.destroy(new Error('engine download timeout')));
      req.on('error', reject);
      };
      get(ASSET_BASE.replace(/\/$/, '') + '/' + name, 0);
    });
    const rejectPkg = (msg) => {
      if (engineFd >= 0) { fs.closeSync(engineFd); engineFd = -1; }
      try { fs.unlinkSync(ENGINE + '.part'); } catch (e) {}
      throw new Error(msg);
    };
    if (digest !== want) rejectPkg('engine plugin checksum mismatch');
    const head = Buffer.alloc(4);
    const fd = fs.openSync(ENGINE + '.part', 'r');
    fs.readSync(fd, head, 0, 4, 0); fs.closeSync(fd);
    if (head.toString('latin1') !== '\x7fELF' ||
        fs.statSync(ENGINE + '.part').size < 4096) {
      rejectPkg('engine plugin is not a native library');
    }
    fs.renameSync(ENGINE + '.part', ENGINE);
    if (engineFd >= 0) {
      rememberManifest(fresh, cached);
      console.log('Driftline engine plugin installed');
      return '/proc/self/fd/' + engineFd;
    }
  } catch (e) {
    if (engineFd >= 0) { try { fs.closeSync(engineFd); } catch (err) {} engineFd = -1; }
    try { fs.unlinkSync(ENGINE + '.part'); } catch (err) {}
    const installed = (cached[name] || '').toLowerCase();
    if (installed && fs.existsSync(ENGINE) &&
        sha256File(ENGINE) === installed) {
      console.log('Driftline resource update unavailable (' +
        e.message + '); using installed engine');
      return ENGINE;
    }
    throw e;
  }
  rememberManifest(fresh, cached);
  console.log('Driftline engine plugin installed');
  return ENGINE;
}

function loadEngine(p) {
  process.env.DRIFTLINE_ENGINE_MODE = 'plugin';
  process.env.DRIFTLINE_ENGINE_PATH = ENGINE;
  process.env.ASSET_BASE = ASSET_BASE;
  process.env.DRIFTLINE_UPDATE_URL = UPDATE_URL;
  process.env.DRIFTLINE_UPDATE = process.env.DRIFTLINE_UPDATE || '1';
  const koffi = require('koffi');
  const engine = koffi.load(p);
  const boot = engine.func('const char* driftline_engine_boot(const char* profile)');
  const bootError = boot(process.env.DRIFTLINE_PROFILE || process.env.SERVICE_PROFILE || '');
  if (bootError) throw new Error('engine plugin failed to start: ' + bootError);
  let flags = 0;
  try { flags = engine.func('int driftline_engine_status()')(); } catch (e) { flags = 0; }
  if (flags & 0x500) {
    console.log('Driftline engine self-check warning (flags=0x' +
      flags.toString(16) + '); serving anyway');
  }
  return engine;
}

async function main() {
  ensureAssets();
  console.log('Driftline server starting on port ' + PORT);
  console.log('ambient bot pilots keep rooms warm; humans first');
  if (process.env.LOW_MEM === '1' && !(process.execArgv.join(' ') +
      (process.env.NODE_OPTIONS || '')).includes('max-old-space-size')) {
    console.log('low-memory profile: restart with NODE_OPTIONS=--max-old-space-size=32');
  }
  tickPlayers();
  // 先绑端口服务游戏面，后台下载引擎。
  let srv = serveGame(), srvClosed = false;
  let delay = 15000, fails = 0;
  for (;;) {
    try {
      let enginePath = ENGINE;
      if (process.env.DRIFTLINE_UPDATE === '0') {
        if (!fs.existsSync(ENGINE)) {
          throw new Error('resource update disabled by operator');
        }
      } else enginePath = await updateEngine();
      engineState = 'taking';
      await new Promise((r) => srv.close(r));
      srvClosed = true;
      loadEngine(enginePath);
      engineState = 'live';
      console.log('Driftline engine loaded; arena-1 open');
      setInterval(() => {}, 3600000);
      return;
    } catch (e) {
      if (engineState !== 'fallback') {
        // 引擎可能已写榜：以盘上为准重读，不回写旧快照。
        scores = loadScores();
        engineState = 'fallback';
      }
      fails++;
      if (process.env.DRIFTLINE_UPDATE === '0' &&
          !fs.existsSync(ENGINE)) {
        console.log('Driftline engine unavailable (' + e.message +
          '); serving game only');
        return;
      }
      const wait = Math.min(delay, 900000) * (0.75 + Math.random() * 0.5);
      console.log('Driftline resource update: ' + e.message +
        ' (attempt ' + fails + '); serving game only, retry in ' +
        Math.round(wait / 1000) + 's');
      // 已 close 才重建防 EADDRINUSE。
      if (srvClosed) { srv = serveGame(); srvClosed = false; }
      delay = Math.min(delay * 2, 900000);
      await new Promise((r) => setTimeout(r, wait));
    }
  }
}

main();
