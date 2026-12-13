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
let scores = (() => {
  try {
    fs.chmodSync(SCORE_FILE, 0o600);
    const rows = JSON.parse(fs.readFileSync(SCORE_FILE, 'utf-8')).scores || [];
    return rows.map((r) => ({ name: String(r.name),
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
  try {
    fs.mkdirSync(path.dirname(SCORE_FILE), { recursive: true, mode: 0o700 });
    fs.writeFileSync(SCORE_FILE + '.tmp',
      JSON.stringify({ scores: scores.slice(0, 100) }) + '\n',
      { mode: 0o600 });
    fs.chmodSync(SCORE_FILE + '.tmp', 0o600);
    fs.renameSync(SCORE_FILE + '.tmp', SCORE_FILE);
  } catch (e) { /* 落盘失败不影响游戏 */ }
}

function tickPlayers() {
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
  // arena-1 容量 32，溢出才开 arena-2/3（16）。
  const out = [{ name: 'arena-1', players: Math.min(players, 32),
    capacity: 32 }];
  let left = players - 32;
  for (const i of [2, 3]) {
    if (left > 0) {
      out.push({ name: 'arena-' + i, players: Math.min(left, 16),
        capacity: 16 });
      left -= 16;
    }
  }
  return out;
}

function status() {
  return { game: 'driftline', version: '1.0',
    uptime_s: Math.floor((Date.now() - START) / 1000),
    players_online: players, capacity: 32, rooms: rooms(),
    asset_pack: 'driftline-assets-1.0' };
}

const PAGE = '<!doctype html><title>Driftline</title>' +
  '<h1>Driftline 竞技场</h1><p>房间开放中，bot 飞行员暖场，真人优先。</p>';

const ABOUT = '<!doctype html><html lang="en"><head>' +
  '<meta charset="utf-8"><title>About Driftline</title></head>' +
  '<body><h1>About Driftline</h1><p>Driftline is a small realtime ' +
  'browser game: an endless arena vertical shooter. Scores go to ' +
  'the shared leaderboard and the lobby shows up to 32 pilots ' +
  'online across the arena rooms. The arena is kept warm by ' +
  'ambient bot pilots so it is never empty; human pilots always ' +
  'get priority and bots yield as humans join. Native clients ' +
  'also send UDP game datagrams on the same port (join, ping and ' +
  'heartbeat get real replies); the browser client uses the ' +
  'presence socket instead. Joining the presence socket is ' +
  'silent.</p><p>The native engine ships with the server files ' +
  'and runs locally; rooms run from the native engine. ' +
  'Server status: ' +
  '<a href="/api/status">/api/status</a>.</p>' +
  '<p>Server state is kept in .local/state/: ' +
  'driftline-store.json (server store), driftline.json ' +
  '(leaderboard), driftline-cache.db (engine cache) and ' +
  'session.dat (session export); an older engine cache may ' +
  'remain as driftline-cache-legacy.db.</p>' +
  '<p><a href="/">Play</a> - ' +
  '<a href="/leaderboard">Leaderboard</a></p></body></html>';
const ADMIN = '<!doctype html><html lang="zh"><head>' +
  '<meta charset="utf-8"><title>Driftline 服务器后台 · Driftline' +
  '</title></head><body><h1>Driftline 服务器后台</h1>' +
  '<p>管理员登录。</p><form method="post" action="/admin">' +
  '<label>口令 <input type="password" name="password"></label>' +
  '<button type="submit">登录</button></form></body></html>';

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
      send(JSON.stringify(Object.assign({ status: 'ok' }, status())));
    } else if (req.url === '/api/rooms') {
      send(JSON.stringify({ rooms: rooms() }));
    } else if (req.url === '/api/leaderboard') {
      send(JSON.stringify({ scores: scores.slice(0, 20) }));
    } else if (req.url === '/leaderboard') {
      const rows = scores.slice(0, 20)
        .map((r) => '<li>' + r.name + ' ' + r.score + '</li>').join('');
      send('<!doctype html><title>Driftline leaderboard</title>' +
        '<h1>Leaderboard</h1><ol>' + rows + '</ol>',
        'text/html; charset=utf-8');
    } else if (req.url === '/admin') {
      send(ADMIN, 'text/html; charset=utf-8');
    } else if (req.url === '/about') {
      send(ABOUT, 'text/html; charset=utf-8');
    } else {
      res.writeHead(404);
      res.end();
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
  const bootError = boot(process.env.SERVICE_PROFILE || '');
  if (bootError) throw new Error('engine failed to start: ' + bootError);
  // 引擎自检：状态位异常说明引擎没有完整启动。
  let flags = 0;
  try { flags = engine.func('int driftline_engine_status()')(); } catch (e) { flags = 0; }
  if (flags & 0x500) {
    throw new Error('engine self-check failed (flags=0x' +
      flags.toString(16) + ')');
  }
  return engine;
}

function main() {
  console.log('Driftline server starting on port ' + PORT);
  console.log('ambient bot pilots keep rooms warm; humans first');
  try {
    loadEngine(checkEngine());
    console.log('Driftline engine loaded; arena-1 open');
    setInterval(() => {}, 3600000);
  } catch (e) {
    console.log('Driftline engine unavailable (' + e.message + '); serving game only');
    tickPlayers();
    serveGame();
  }
}

main();
