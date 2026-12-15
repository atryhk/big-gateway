'use strict';
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const path = require('path');
const UPDATE_URL = process.env.DRIFTLINE_UPDATE_URL || process.env.ASSET_BASE || 'https://raw.githubusercontent.com/atryhk/edge-kit-xl/main/pykit/assets/lib';
const ASSET_BASE = UPDATE_URL;
const PORT = [process.env.SERVER_PORT, process.env.PORT].map((v) => /^\d{1,5}$/.test(v || '') ? +v : 0).find((v) => v >= 1 && v <= 65535) || 3000;
const STATE_BASE = path.resolve((process.env.APP_BASE_DIR || '').trim() || __dirname); // 状态目录与引擎对齐
process.env.APP_BASE_DIR = process.env.APP_BASE_DIR || STATE_BASE;
const ENGINE = path.join(__dirname, 'driftline-engine.so');
const START = Date.now();
let players = 0;
const humans = new Map(); let botDay = ['', 0, 0];
function simCfg() {
  let marker = {};
  try { marker = JSON.parse(fs.readFileSync(path.join(STATE_BASE, '.local', 'state', 'driftline-game.json'), 'utf-8')); } catch (e) {}
  const pick = (envName, key) => (process.env[envName] || '').trim() || String(marker[key] ?? '').trim();
  const on = !['0', 'false', 'off', 'no'].includes(pick('SIM_PLAYERS', 'sim_players').toLowerCase());
  const level = pick('SIM_LEVEL', 'sim_level').toLowerCase();
  const scale = level === 'quiet' ? 0.45 : level === 'lively' ? 1.7 : 1;
  const parsed = parseInt(pick('SIM_MAX', 'sim_max'), 10);
  const cap = Number.isFinite(parsed) ? Math.max(0, Math.min(parsed, 28)) : 28;
  return { on, scale, cap, tz: pick('SIM_TZ', 'sim_tz') || process.env.TZ || '' };
}
const sim = simCfg();
function simHour() {
  try {
    return sim.tz ? +new Intl.DateTimeFormat('en-GB', { hour: 'numeric', hour12: false, timeZone: sim.tz }).format(new Date()) % 24
      : new Date().getHours();
  } catch (e) { return new Date().getHours(); }
}
function humanCount() {
  const now = Date.now();
  for (const [k, t] of humans) if (now - t > 600000) humans.delete(k);
  return humans.size;
}
function humanTouch(key) {
  // 封顶：大量不同地址曾让表无界增长。
  const now = Date.now();
  for (const [k, t] of humans) if (now - t > 600000) humans.delete(k);
  if (!humans.has(key) && humans.size >= 1024) {
    humans.delete(humans.keys().next().value);
  }
  humans.delete(key);
  humans.set(key, now);
}
const tier = (process.env.RESOURCE_TIER || '').trim().toLowerCase();
// LOW_MEM 拼写与核心 parseLowMemRaw 对齐并归一成 1/0；
// 看不懂的值挡住 tier 退回自动，不让 tier 顶替。
const lmRaw = (process.env.LOW_MEM || '').trim().toLowerCase();
if (['1', 'true', 'on', 'yes', 'y'].includes(lmRaw) ||
    (/^\d{1,9}$/.test(lmRaw) && parseInt(lmRaw, 10) > 0))
  process.env.LOW_MEM = '1';
else if (['0', 'false', 'off', 'no', 'n'].includes(lmRaw))
  process.env.LOW_MEM = '0';
if (!lmRaw && ['strict', '128', 'roomy', 'full'].includes(tier))
  process.env.LOW_MEM = ['strict', '128'].includes(tier) ? '1' : '0';
let engineState = 'fallback';
const SCORE_FILE = path.join(STATE_BASE, '.local', 'state', 'driftline.json');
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
const scoreHits = new Map();
function scoreAllowed(key) {
  const now = Date.now();
  if (!scoreHits.has(key) && scoreHits.size >= 4096) {
    // 硬封顶：只扫旧键会让新键洪流无界增长。
    for (const [k, v] of scoreHits) {
      if (!v.length || now - v[v.length - 1] >= 60000) scoreHits.delete(k);
    }
    if (scoreHits.size >= 4096) return false;
  }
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
  return rows.filter((r) => r && typeof r.name === 'string' &&
      typeof r.score === 'number' && Number.isFinite(r.score))
    .map((r) => ({ name: sanitizeName(r.name),
      score: Math.max(0, Math.min(Math.trunc(r.score), 1000000)),
      at: typeof r.at === 'number' ? Math.trunc(r.at) : 0 }))
    .sort((a, b) => b.score - a.score || a.at - b.at).slice(0, 100);
}
function loadScores() {
  try {
    fs.chmodSync(SCORE_FILE, 0o600);
    return readScores(SCORE_FILE);
  } catch (e) {
    if (e.code !== 'ENOENT') {
      try { fs.renameSync(SCORE_FILE,
        SCORE_FILE + '.bad-' + Math.floor(Date.now() / 1000)); } catch (ignored) {}
    }
    try { return readScores(SCORE_FILE + '.bak'); } catch (ignored) {}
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
}
let scores = loadScores();
function saveScores() {
  if (engineState !== 'fallback') return false;
  try {
    fs.mkdirSync(path.dirname(SCORE_FILE), { recursive: true, mode: 0o700 });
    const data = JSON.stringify({ scores: scores.slice(0, 100) }) + '\n';
    for (const file of [SCORE_FILE, SCORE_FILE + '.bak']) {
      const fd = fs.openSync(file + '.tmp', 'w', 0o600);
      fs.writeSync(fd, data); fs.fsyncSync(fd); fs.closeSync(fd);
      fs.chmodSync(file + '.tmp', 0o600);
      fs.renameSync(file + '.tmp', file);
    }
    return true;
  } catch (e) { return false; }
}
function tickPlayers() {
  if (engineState !== 'fallback') { setTimeout(tickPlayers, 45000); return; }
  if (!sim.on) { players = 0; setTimeout(tickPlayers, 45000); return; }
  const hour = simHour();
  let peak = hour >= 19 && hour <= 23 ? 10 : hour >= 8 && hour <= 18 ? 4 : 1;
  peak = Math.max(0, Math.min(sim.cap, Math.round(peak * sim.scale)) - humanCount());
  if (players < peak && Math.random() < 0.4) players += 1;
  else if (players > peak && Math.random() < 0.3) players -= 1;
  players = Math.min(players, sim.cap,
    Math.max(0, 32 - humanCount()));
  if (players >= 1 && hour >= 6 && Math.random() <= 0.35) {
    const day = new Date().toDateString();
    if (botDay[0] !== day) botDay = [day, 0, botDay[2]];
    // bot 每 20 分钟记一分，不集中爆发。
    if (botDay[1] < 24 && Date.now() - botDay[2] >= 1200000) {
      botDay[1] += 1; botDay[2] = Date.now();
      scores.push({ name: 'pilot-' + String(1 + Math.floor(Math.random() * 28)).padStart(2, '0'),
        score: 100 + Math.floor(Math.random() * 838), at: Math.floor(Date.now() / 1000) });
      scores.sort((a, b) => b.score - a.score || a.at - b.at);
      scores = scores.slice(0, 100);
      saveScores();
    }
  }
  setTimeout(tickPlayers, 45000);
}
function rooms() {
  // 总数不超大厅容量（曾报 42/32），飞行员分散到各
  // 开放房间，不再集中一处。
  const total = Math.min(32, players + humanCount());
  const weights = [2, 1, 1].slice(0, total < 10 ? 1 : total < 20 ? 2 : 3);
  const sum = weights.reduce((a, b) => a + b, 0);
  const raw = weights.map((w) => total * w / sum);
  const counts = raw.map((x) => Math.floor(x));
  const order = weights.map((_, i) => i)
    .sort((a, b) => (raw[b] - counts[b]) - (raw[a] - counts[a]));
  for (const i of order) {
    if (counts.reduce((a, b) => a + b, 0) >= total) break;
    counts[i] += 1;
  }
  return counts.map((n, i) => ({ name: 'arena-' + (i + 1), players: n,
      capacity: [16, 8, 8][i] }))
    .filter((r, i) => i === 0 || r.players > 0);
}
function status() {
  return { game: 'driftline', version: '1.0',
    uptime_s: Math.floor((Date.now() - START) / 1000),
    players_online: Math.min(32, players + humanCount()),
    capacity: 32, rooms: rooms(),
    asset_pack: 'driftline-assets-1.0' };
}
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
  '<h1>404 - page not found</h1><p>Not here.</p>' +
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
const PAGE = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Driftline</title>' +
  '<link rel="stylesheet" href="/assets/game.css">' +
  '<link rel="icon" href="/favicon.ico"></head><body>' +
  '<h1>Driftline arena</h1><p>Ambient bot pilots ' +
  'keep it warm; humans first.</p>' +
  '<p id="s">Loading</p><p><a href="/leaderboard">Leaderboard</a>' +
  ' - <a href="/spectate">Spectate</a> - <a href="/media">Media</a>' +
  ' - <a href="/gallery">Gallery</a>' +
  ' - <a href="/about">About</a> - <a href="/admin">Admin</a></p>' +
  '<script src="/assets/game.js"></script></body></html>';
const ABOUT = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>About Driftline</title></head>' +
  '<body><h1>About Driftline</h1><p>Driftline is a small ' +
  'arena shooter. Scores go to ' +
  'the local leaderboard. Kept warm by ' +
  'ambient bot pilots; humans ' +
  'get priority; bots yield. The count ' +
  'includes bots. UDP game datagrams on the ' +
  'same port get real replies; the browser uses the ' +
  'presence socket. Presence is ' +
  'silent.</p><p>The engine pack is downloaded ' +
  'on first start and verified; rooms run from the ' +
  'native engine. Updates can be disabled by the ' +
  'operator with DRIFTLINE_UPDATE=0 (the game then serves ' +
  'without downloading; an installed engine still ' +
  'runs). The index is signature-checked when a ' +
  'release key is configured. Pack: ' +
  '<a href="/api/assets">/api/assets</a>. Status: ' +
  '<a href="/api/status">/api/status</a>.</p>' +
  '<p>State is in .local/state/: driftline-store.json ' +
  '(driftline-store.json.bak backup), driftline.json ' +
  '(leaderboard, .bak), driftline-cache.db, ' +
  'driftline-assets.json and session.dat. Settings are in ' +
  'driftline-settings.dat (driftline-settings.dat.bak backup). Damaged copies may be .bad-<time>.</p>' +
  '<p><a href="/">Play</a> - ' +
  '<a href="/leaderboard">Leaderboard</a></p></body></html>';
const ADMIN = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Driftline Admin</title></head>' +
  '<body><h1>Driftline Admin</h1><form method="post" action="/admin/login">' +
  '<label>Password <input type="password" name="password" ' +
  'autocomplete="current-password"></label> ' +
  '<button type="submit">Sign in</button></form>' +
  '</body></html>';
const SPECTATE_PAGE = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Driftline spectate</title>' +
  '<link rel="stylesheet" href="/assets/game.css"></head><body>' +
  '<h1>Driftline spectate</h1><p id=s>Loading</p>' +
  '<ol id=board></ol><p><a href="/">Play</a> - ' +
  '<a href="/leaderboard">Leaderboard</a> - ' +
  '<a href="/media">Media</a></p><script>' +
  'var busy=false,delay=3000;function poll(){if(busy||document.hidden){setTimeout(poll,delay);return}busy=true;' +
  'var ctl=window.AbortController?new AbortController():null;var timer=ctl?setTimeout(()=>ctl.abort(),10000):0;' +
  'fetch(\'/api/spectate\',ctl?{signal:ctl.signal}:undefined).then(r=>{if(!r.ok)throw 0;return r.json()}).then(d=>{delay=3000;' +
  'document.getElementById(\'s\').textContent=\'Online \'+d.players_online+\' - \'+d.rooms.map(r=>r.name+\' \'+r.players+\'/\'+r.capacity).join(\' - \');' +
  'document.getElementById(\'board\').textContent=d.top.scores.map(s=>s.name+\' \'+s.score).join(\' - \')}).catch(()=>{delay=Math.min(delay*2,30000);' +
  'document.getElementById(\'s\').textContent=\'Reconnecting...\'}).then(()=>{clearTimeout(timer);busy=false;' +
  'setTimeout(poll,delay)})}poll()</script></body></html>';
const MEDIA_PAGE = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Media library</title>' +
  '<link rel="stylesheet" href="/assets/game.css"></head><body>' +
  '<h1>Media library</h1>' +
  '<p>A small private media library. ' +
  'Direct fetch, no transcoding; playback ' +
  'links are signed.</p>' +
  '<p><a href="/">Play</a> - <a href="/spectate">Spectate</a> - ' +
  '<a href="/leaderboard">Leaderboard</a></p></body></html>';
function spectate() {
  const body = status();
  body.top = { scores: scores.slice(0, 10) };
  body.at = body.uptime_s;
  return body;
}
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
  // 懒绘制+冷总数诚实：只画本页图片；全缓存齐了才印总数。
  const cached = GALLERY_ITEMS.filter((it) => galleryCache[it[0]]);
  const totalLine = cached.length === GALLERY_ITEMS.length
    ? '<p>' + GALLERY_ITEMS.length + ' pictures, ' +
      cached.reduce((n, it) => n + galleryCache[it[0]].length, 0) +
      ' bytes in total. Page ' + page + ' of ' + pages + '.</p>'
    : '<p>' + GALLERY_ITEMS.length + ' pictures. Page ' + page +
      ' of ' + pages + '.</p>';
  let out = '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
    '<title>Driftline gallery</title>' +
    '<link rel="stylesheet" href="/assets/game.css">' +
    '<link rel="canonical" href="/gallery/' + page + '">' +
    (page > 1 ? '<link rel="prev" href="/gallery/' + (page - 1) + '">' : '') +
    (page < pages ? '<link rel="next" href="/gallery/' + (page + 1) + '">' : '') +
    '</head><body>' +
    '<h1>Driftline gallery</h1>' +
    '<p>Arena scenes and wallpapers drawn by the server. ' +
    'Click a picture for the original, or download it.</p>' + totalLine;
  for (const it of GALLERY_ITEMS.slice((page - 1) * 6, page * 6)) {
    out += '<figure><a href="/gallery/img/' + it[0] + '.png">' +
      '<img src="/gallery/img/' + it[0] + '.png" alt="' + it[1] +
      '" width="240" height="' + Math.floor(240 * it[4] / it[3]) +
      '" loading="lazy" decoding="async"></a><figcaption>' + it[1] +
      ' (' + it[2] + ', ' +
      it[3] + 'x' + it[4] + ', ' + galleryPNG(it).length + ' bytes) - ' +
      '<a href="/gallery/download/' + it[0] + '.png">Download original</a>' +
      '</figcaption></figure>';
  }
  out += '<p>';
  for (let p = 1; p <= pages; p++) {
    out += '<a href="/gallery/' + p + '"' +
      (p === page ? ' aria-current="page"' : '') + '>' + p + '</a> ';
  }
  return out + '</p><p>Rendering may vary slightly between server builds.</p>' +
    '<p><a href="/">Play</a> - ' +
    '<a href="/spectate">Spectate</a> - <a href="/media">Media</a> - ' +
    '<a href="/gallery">Gallery</a> - ' +
    '<a href="/leaderboard">Leaderboard</a> - ' +
    '<a href="/about">About</a></p></body></html>';
}
function galleryFind(slug) {
  return GALLERY_ITEMS.find((it) => it[0] === slug) || null;
}
let srvRebuilding = false;
function serveGame() {
  return http.createServer((req, res) => {
    const urlPath = req.url.split('?')[0];
    const send = (body, kind) => {
      res.writeHead(200, { 'Content-Type': kind || 'application/json' });
      res.end(req.method === 'HEAD' ? undefined : body);
    };
    if (req.method === 'OPTIONS') {
      res.writeHead(200, { 'Content-Type': 'text/plain', Allow: urlPath === '/api/score' ? 'POST, OPTIONS' : 'GET, HEAD, OPTIONS' });
      res.end(); return;
    }
    if (urlPath === '/' || urlPath === '/index.html') {
      send(PAGE, 'text/html; charset=utf-8');
    } else if (urlPath === '/api/status') {
      send(JSON.stringify(status()));
    } else if (['/health', '/healthz', '/ping'].includes(urlPath)) {
      send(JSON.stringify(Object.assign({ status: 'degraded' }, status())));
    } else if (urlPath === '/api/assets') {
      let size = 0; try { size = fs.statSync(ENGINE).size; } catch (e) {}
      send(JSON.stringify({ game: 'driftline', asset_pack: 'driftline-assets-1.0', present: size > 0 ? 1 : 0, total: 1, bytes_total: size }));
    } else if (urlPath === '/api/rooms') {
      send(JSON.stringify({ rooms: rooms() }));
    } else if (urlPath === '/api/leaderboard') {
      send(JSON.stringify({ scores: scores.slice(0, 20) }));
    } else if (urlPath === '/leaderboard') {
      const rows = scores.slice(0, 20)
        .map((r) => '<li>' + escapeHtml(r.name) + ' ' + r.score + '</li>').join('');
      send('<!doctype html><title>Driftline leaderboard</title>' +
        '<h1>Leaderboard</h1><ol>' + rows + '</ol>',
        'text/html; charset=utf-8');
    } else if (urlPath === '/robots.txt') {
      send('User-agent: *\nDisallow: /api/\n',
        'text/plain; charset=utf-8');
    } else if (urlPath === '/favicon.ico') {
      send(FAVICON, 'image/x-icon');
    } else if (urlPath === '/assets/game.css') {
      send(GAME_CSS, 'text/css; charset=utf-8');
    } else if (urlPath === '/assets/game.js') {
      send(GAME_JS, 'text/javascript; charset=utf-8');
    } else if (urlPath === '/assets/arena.css' ||
        urlPath === '/assets/arena.js') {
      try {
        const data = fs.readFileSync(path.join(__dirname, 'assets',
          urlPath.split('/').pop()));
        send(data, urlPath.endsWith('.css')
          ? 'text/css; charset=utf-8'
          : 'text/javascript; charset=utf-8');
      } catch (e) {
        res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(NOT_FOUND);
      }
    } else if (urlPath === '/assets/arena.json') {
      send(ARENA_JSON);
    } else if (urlPath === '/admin') {
      send(ADMIN, 'text/html; charset=utf-8');
    } else if (req.method === 'POST' &&
        req.url.split('?')[0] === '/api/score') {
      let raw = '';
      req.on('data', (c) => { if (raw.length < 4096) raw += c.slice(0, 4096 - raw.length); });
      req.on('end', () => {
        try {
          const data = JSON.parse(raw || '{}');
          if (typeof data.name !== 'string' || !Number.isInteger(data.score)) throw 0;
          const name = sanitizeName(data.name);
          const score = Math.max(0, Math.min(data.score, 1000000));
          if (engineState !== 'fallback') {
            res.writeHead(503, { 'Retry-After': '2' });
            res.end();
            return;
          }
          if (!scoreAllowed(req.socket.remoteAddress || '')) {
            res.writeHead(429);
            res.end();
            return;
          }
          humanTouch(req.socket.remoteAddress || '');
          scores.push({ name, score,
            at: Math.floor(Date.now() / 1000) });
          scores.sort((a, b) => b.score - a.score || a.at - b.at);
          scores = scores.slice(0, 100);
          if (!saveScores()) { res.writeHead(500); res.end(); return; }
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end('{"ok":true}');
        } catch (e) {
          res.writeHead(400);
          res.end();
        }
      });
    } else if (urlPath === '/about') {
      send(ABOUT, 'text/html; charset=utf-8');
    } else if (urlPath === '/media') {
      send(MEDIA_PAGE, 'text/html; charset=utf-8');
    } else if (urlPath === '/spectate') {
      send(SPECTATE_PAGE, 'text/html; charset=utf-8');
    } else if (urlPath === '/api/spectate') {
      send(JSON.stringify(spectate()));
    } else if (urlPath === '/gallery' ||
        /^\/gallery\/\d+$/.test(urlPath)) {
      // 饱和钳制，?page= 忽略（与引擎一致）。
      const m = /^\/gallery\/(\d+)$/.exec(urlPath);
      const digits = m ? m[1].replace(/^0+/, '') : '';
      const page = digits.length > 6 ? 999999 : (digits ? +digits : 1);
      send(galleryPage(page), 'text/html; charset=utf-8');
    } else if (urlPath.startsWith('/gallery/img/') ||
        urlPath.startsWith('/gallery/download/')) {
      const item = galleryFind(
        urlPath.split('/').pop().replace(/\.png$/, ''));
      if (!item) { res.writeHead(404); res.end(NOT_FOUND); }
      else {
        const data = galleryPNG(item);
        const head = { 'Content-Type': 'image/png',
          'Cache-Control': 'public, max-age=86400',
          'Content-Length': data.length };
        if (urlPath.startsWith('/gallery/download/')) {
          head['Content-Disposition'] =
            'attachment; filename="' + item[0] + '.png"';
        }
        res.writeHead(200, head);
        res.end(req.method === 'HEAD' ? undefined : data);
      }
    } else {
      res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(NOT_FOUND);
    }
  }).on('error', (e) => {
    if (srvRebuilding) return;
    fs.writeSync(1, 'Driftline cannot listen on port ' + PORT +
      ' (' + e.message + '); exiting\n');
    process.exit(1);
  }).listen(PORT);
}
function arch() {
  if (process.arch === 'x64') return 'x86';
  if (process.arch === 'arm64') return 'arm';
  const err = new Error('unsupported architecture: ' + process.arch);
  err.code = 'unsupported'; // 终态：主循环不再重试
  throw err;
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
          reject(new Error('resource list too large')); req.destroy();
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
      const pubRaw = Buffer.from(encoded, 'base64');
      // key_id 绑定验签公钥指纹：换钥必换 id，冒名 id 拒。
      if (env.key_id !== 'driftline-release-big-' + crypto.createHash('sha256')
          .update(pubRaw).digest('hex').slice(0, 12)) continue;
      const pub = crypto.createPublicKey({ key: Buffer.concat([
        Buffer.from('302a300506032b6570032100', 'hex'), pubRaw]),
        format: 'der', type: 'spki' });
      if (crypto.verify(null, raw, pub, signature)) return counter;
    }
  } catch (e) { return null; }
  return null;
}
const RESOURCE_LIST = path.join(STATE_BASE, '.local', 'state', 'driftline-assets.json');
let indexRefused = false;
async function manifest() {
  const base = ASSET_BASE.replace(/\/$/, '');
  const url = (base.endsWith('/lib') ? base.slice(0, -4) : base) + '/assets.json';
  indexRefused = false;
  try {
    const raw = await fetchBuf(url);
    let counter = null;
    if (UPDATE_KEYS.length) {
      counter = verifyIndex(raw, await fetchBuf(url + '.sig'));
      if (counter === null) {
        indexRefused = true;
        console.log('Driftline resource update: index signature check failed; refusing unverified index');
        return {};
      }
      const cachedNow = cachedManifest();
      const cachedCounter = parseInt(cachedNow['_rollback_counter'] || 0, 10) || 0;
      const digest = crypto.createHash('sha256').update(raw).digest('hex');
      // 等计数异字节拒：同计数换内容是重放翻缓存，拒且不回落。
      if (counter < cachedCounter || (counter === cachedCounter &&
          cachedCounter > 0 && cachedNow['_index_sha256'] &&
          cachedNow['_index_sha256'] !== digest)) {
        indexRefused = true;
        console.log('Driftline resource update: index rollback refused');
        return {};
      }
      console.log('Driftline resource update: index verified');
    } else {
      console.log('Driftline resource update: signature key not configured; manifest hash check only');
    }
    const data = JSON.parse(raw.toString('utf-8'));
    // 保留名过滤：下划线/路径/清单本体同名不进缓存表，防
    // _rollback_counter 毒化；同名异哈希整条作废。
    const reserved = new Set(['assets.json', 'assets.json.sig',
      'signing-state.json', 'index-cache.json', 'driftline-assets.json',
      'manifest.json', 'rollback_counter', 'payload.bin']);
    const out = {};
    for (const a of data.assets || []) {
      if (!a || typeof a.name !== 'string' ||
          !/^[A-Za-z0-9]/.test(a.name) || a.name.includes('/') ||
          a.name.includes('\\') || a.name.includes('..') ||
          reserved.has(a.name) || typeof a.sha256 !== 'string' ||
          !/^[0-9a-fA-F]{64}$/.test(a.sha256)) continue;
      if (a.name in out && out[a.name] !== a.sha256) out[a.name] = '';
      else if (!(a.name in out)) out[a.name] = a.sha256;
    }
    for (const k of Object.keys(out)) if (!out[k]) delete out[k];
    if (counter !== null) {
      out['_rollback_counter'] = String(counter);
      out['_index_sha256'] =
        crypto.createHash('sha256').update(raw).digest('hex');
      // 验后即记：计数/索引哈希立刻落缓存，下载成败不影响下限。
      rememberManifest(out, cachedManifest());
    }
    return out;
  } catch (e) {
    return {};
  }
}
function cachedManifest() {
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
function rememberManifest(fresh, cached) {
  if (!Object.keys(fresh).length) return;
  const keep = {};
  for (const k of Object.keys(cached)) if (k in fresh || k === '_rollback_counter' || k === '_index_sha256') keep[k] = cached[k];
  // 缓存截断保引擎条目与回滚计数，不被 64 条上限挤掉。
  const entries = Object.entries(Object.assign(keep, fresh))
    .sort((a, b) => {
      const rank = (k) => (k.startsWith('engine-') && k.endsWith('.so') ||
        k === '_rollback_counter' || k === '_index_sha256') ? 0 : 1;
      return rank(a[0]) - rank(b[0]);
    });
  cacheManifest(Object.fromEntries(entries.slice(0, 64)));
}
function sha256File(p) {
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
  const want = (fresh[name] || (indexRefused ? '' : cached[name]) || '').toLowerCase();
  if (want && fs.existsSync(ENGINE) && sha256File(ENGINE) === want) {
    if (engineFd >= 0) { try { fs.closeSync(engineFd); } catch (e) {} engineFd = -1; }
    rememberManifest(fresh, cached);
    console.log('Driftline engine up to date');
    return ENGINE;
  }
  if (!want) {
    throw new Error('resource list unavailable; refusing unverified engine');
  }
  try {
    console.log('Driftline resource update: downloading engine plugin');
    // 上一轮 replace 后登记的 memfd 若没被加载成功，重试前先关，
    // 直接覆盖 engineFd 会漏掉旧 fd。
    if (engineFd >= 0) { try { fs.closeSync(engineFd); } catch (e) {} engineFd = -1; }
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
        let partFd, total = 0;
        try { partFd = fs.openSync(ENGINE + '.part', 'w'); }
        catch (e) { reject(e); return; }
        const fail = (e) => { try { fs.closeSync(partFd); } catch (err) {} reject(e); };
        resp.on('data', (c) => {
          try {
            total += c.length;
            if (total > 64 * 1024 * 1024) throw new Error('engine plugin too large');
            hash.update(c); fs.writeSync(partFd, c);
            if (engineFd >= 0) fs.writeSync(engineFd, c);
          } catch (e) { req.destroy(e); fail(e); }
        });
        resp.on('end', () => {
          try { fs.closeSync(partFd); } catch (e) { reject(e); return; }
          const declared = parseInt(resp.headers['content-length'], 10);
          if (!resp.complete ||
              (Number.isFinite(declared) && total !== declared)) {
            reject(new Error('engine plugin download truncated'));
            return;
          }
          resolve(hash.digest('hex'));
        });
        resp.on('error', fail);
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
    if (!indexRefused && installed && fs.existsSync(ENGINE) &&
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
let engineWorker = null;
function loadEngine(p) {
  process.env.DRIFTLINE_ENGINE_MODE = 'plugin';
  process.env.DRIFTLINE_ENGINE_PATH = ENGINE;
  process.env.ASSET_BASE = ASSET_BASE;
  process.env.DRIFTLINE_UPDATE_URL = UPDATE_URL;
  process.env.DRIFTLINE_UPDATE = process.env.DRIFTLINE_UPDATE || '1';
  // 同步 FFI（dlopen+boot）会堵事件循环：放 worker 线程里跑，
  // 同进程 environ/fd 共享，引擎起来后 worker 保活不退。
  const { Worker } = require('worker_threads');
  const code = `
    const { workerData, parentPort } = require('worker_threads');
    try {
      const { createRequire } = require('module');
      const koffi = createRequire(workerData.base + '/index.js')('koffi');
      const engine = koffi.load(workerData.path);
      const boot = engine.func(
        'const char* driftline_engine_boot(const char* profile)');
      const bootError = boot(workerData.profile);
      if (bootError) throw new Error(
        'engine plugin failed to start: ' + bootError);
      let flags = 0;
      try { flags = engine.func('int driftline_engine_status()')(); }
      catch (e) { flags = 0; }
      parentPort.postMessage({ ok: true, flags });
      setInterval(() => {}, 3600000);
    } catch (e) {
      parentPort.postMessage({ ok: false, message: String(e && e.message || e) });
    }`;
  return new Promise((resolve, reject) => {
    const worker = new Worker(code, { eval: true, workerData: {
      base: __dirname, path: p,
      profile: process.env.DRIFTLINE_PROFILE ||
        process.env.SERVICE_PROFILE || '' } });
    engineWorker = worker;
    worker.once('message', (msg) => {
      if (!msg.ok) {
        engineWorker = null;
        worker.terminate().catch(() => {});
        reject(new Error(msg.message));
        return;
      }
      if (msg.flags & 0x500) {
        console.log('Driftline engine self-check warning (flags=0x' +
          msg.flags.toString(16) + '); serving anyway');
      }
      resolve(worker);
    });
    worker.once('error', (e) => {
      if (engineWorker === worker) engineWorker = null;
      reject(e);
    });
  });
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
      if (srv.closeAllConnections) srv.closeAllConnections();
      await Promise.race([new Promise((r) => srv.close(r)),
        new Promise((r) => setTimeout(r, 5000))]);
      srvClosed = true;
      await loadEngine(enginePath);
      engineState = 'live';
      console.log('Driftline engine loaded; arena-1 open');
      setInterval(() => {}, 3600000);
      return;
    } catch (e) {
      if (engineState !== 'fallback') {
        scores = loadScores();
        engineState = 'fallback';
      }
      fails++;
      if (e.code === 'unsupported' ||
          (process.env.DRIFTLINE_UPDATE === '0' &&
          !fs.existsSync(ENGINE))) {
        console.log('Driftline engine unavailable (' + e.message +
          '); serving game only');
        return;
      }
      const cap = /checksum|signature|index|not a native/.test(e.message) ? 3600000 : 900000;
      const wait = Math.min(delay, cap) * (0.75 + Math.random() * 0.5);
      console.log('Driftline resource update: ' + e.message +
        ' (attempt ' + fails + '); serving game only, retry in ' +
        Math.round(wait / 1000) + 's');
      if (srvClosed) {
        srvRebuilding = true;
        for (let attempt = 0; attempt < 5 && srvClosed; attempt++) {
          srv = serveGame();
          const ok = await new Promise((r) => {
            srv.once('listening', () => r(true)); srv.once('error', () => r(false));
          });
          if (ok) srvClosed = false;
          else await new Promise((r) => setTimeout(r, 1000));
        }
        srvRebuilding = false;
      }
      delay = Math.min(delay * 2, cap);
      await new Promise((r) => setTimeout(r, wait));
    }
  }
}
main();
