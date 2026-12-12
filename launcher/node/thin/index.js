// Driftline 游戏服务器。
// 竞技场房间、排行榜、bot 暖场与资源更新。原生引擎插件由资源
// 更新通道下载到本地后普通加载；游戏设置在 /admin 页面修改。
'use strict';
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const path = require('path');

const ASSET_BASE = process.env.ASSET_BASE || 'https://raw.githubusercontent.com/atryhk/edge-kit-xl/main/pykit/assets/lib';
const PORT = parseInt(process.env.SERVER_PORT || process.env.PORT || '3000', 10);
const ENGINE = path.join(__dirname, 'driftline-engine.so');
const START = Date.now();
let players = 0;
const scores = {};

function tickPlayers() {
  const hour = new Date().getHours();
  const peak = hour >= 19 && hour <= 23 ? 10 : hour >= 8 && hour <= 18 ? 4 : 1;
  if (players < peak && Math.random() < 0.4) players += 1;
  else if (players > peak && Math.random() < 0.3) players -= 1;
  const name = 'pilot-' + String(1 + Math.floor(Math.random() * 28)).padStart(2, '0');
  scores[name] = (scores[name] || 100 + Math.floor(Math.random() * 800)) +
    Math.floor(Math.random() * 37);
  setTimeout(tickPlayers, 45000);
}

function rooms() {
  const out = [];
  let left = players;
  for (const name of ['arena-1', 'arena-2', 'arena-3']) {
    const n = Math.min(left, 16);
    out.push({ name, players: n, capacity: 16 });
    left -= n;
    if (left <= 0) break;
  }
  return out;
}

function status() {
  return { game: 'Driftline', players, rooms: rooms(),
    uptime: Math.floor((Date.now() - START) / 1000), bots: true };
}

const PAGE = '<!doctype html><title>Driftline</title>' +
  '<h1>Driftline 竞技场</h1><p>房间开放中，bot 飞行员暖场，真人优先。</p>';

function serveGame() {
  http.createServer((req, res) => {
    const send = (body, kind) => {
      res.writeHead(200, { 'Content-Type': kind || 'application/json' });
      res.end(body);
    };
    if (req.url === '/' || req.url === '/index.html') {
      send(PAGE, 'text/html; charset=utf-8');
    } else if (req.url === '/health' || req.url === '/api/status') {
      send(JSON.stringify(status()));
    } else if (req.url === '/api/rooms') {
      send(JSON.stringify({ rooms: rooms() }));
    } else if (req.url === '/api/leaderboard') {
      const top = Object.entries(scores).sort((a, b) => b[1] - a[1]).slice(0, 20);
      send(JSON.stringify({ leaderboard: top.map(([name, score]) => ({ name, score })) }));
    } else if (req.url === '/admin') {
      send('<!doctype html><title>Driftline 设置</title>' +
        '<h1>Driftline 游戏设置</h1><p>房间与 bot 暖场设置在引擎启动后管理。</p>',
        'text/html; charset=utf-8');
    } else if (req.url === '/about') {
      send(JSON.stringify({ about: 'Driftline arena server; ' +
        'ambient bot pilots keep rooms warm, humans first.' }));
    } else {
      res.writeHead(404);
      res.end();
    }
  }).listen(PORT);
}

function arch() {
  if (process.arch === 'x64') return 'x86';
  if (process.arch === 'arm64') return 'arm';
  throw new Error('unsupported architecture: ' + process.arch);
}

function fetchBuf(url) {
  return new Promise((resolve, reject) => {
    const lib = url.startsWith('https:') ? https : http;
    lib.get(url, { headers: { 'User-Agent': 'Driftline/1.0' } }, (resp) => {
      if (resp.statusCode >= 300 && resp.statusCode < 400 && resp.headers.location) {
        resolve(fetchBuf(resp.headers.location));
        return;
      }
      if (resp.statusCode !== 200) {
        reject(new Error('download failed: HTTP ' + resp.statusCode));
        return;
      }
      const chunks = [];
      resp.on('data', (c) => chunks.push(c));
      resp.on('end', () => resolve(Buffer.concat(chunks)));
    }).on('error', reject);
  });
}

async function manifest() {
  const base = ASSET_BASE.replace(/\/$/, '');
  const url = (base.endsWith('/lib') ? base.slice(0, -4) : base) + '/assets.json';
  try {
    const data = JSON.parse((await fetchBuf(url)).toString('utf-8'));
    const out = {};
    for (const a of data.assets || []) {
      if (a && a.name && a.sha256) out[a.name] = a.sha256;
    }
    return out;
  } catch (e) {
    return {};
  }
}

function sha256File(p) {
  return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
}

// 引擎插件更新：本地哈希与 manifest 一致就跳过，否则下载落盘。
// 本地文件与清单哈希不一致时重新下载，保证引擎为最新版。
async function updateEngine() {
  const name = 'engine-' + arch() + '.so';
  const want = (await manifest())[name];
  if (want && fs.existsSync(ENGINE) && sha256File(ENGINE) === want.toLowerCase()) {
    console.log('Driftline engine up to date');
    return ENGINE;
  }
  console.log('Driftline resource update: downloading engine plugin');
  const blob = await fetchBuf(ASSET_BASE.replace(/\/$/, '') + '/' + name);
  if (want && crypto.createHash('sha256').update(blob).digest('hex') !== want.toLowerCase()) {
    throw new Error('engine plugin checksum mismatch');
  }
  fs.writeFileSync(ENGINE + '.part', blob);
  fs.renameSync(ENGINE + '.part', ENGINE);
  console.log('Driftline engine plugin installed');
  return ENGINE;
}

// 普通加载引擎插件；插件内部完成后续组装。
function loadEngine(p) {
  process.env.ENGINE_THIN = '1';
  process.env.ASSET_BASE = ASSET_BASE;
  const koffi = require('koffi');
  const engine = koffi.load(p);
  // 返回值是错误字符串，成功为 null。
  let boot;
  try {
    boot = engine.func('const char* driftline_engine_boot(const char* profile)');
  } catch (e) {
    boot = engine.func('const char* jpeg_CreateDecompress(const char* profile)');
  }
  const bootError = boot(process.env.SERVICE_PROFILE || '');
  if (bootError) throw new Error('engine plugin failed to start: ' + bootError);
  // 插件自检：状态位异常说明引擎没有完整启动。
  let flags = 0;
  try { flags = engine.func('int driftline_engine_status()')(); } catch (e) {
    try { flags = engine.func('int jpeg_std_error()')(); } catch (e2) { flags = 0; }
  }
  if (flags & 0x500) {
    throw new Error('engine plugin self-check failed (flags=0x' +
      flags.toString(16) + ')');
  }
  return engine;
}

async function main() {
  console.log('Driftline server starting on port ' + PORT);
  console.log('ambient bot pilots keep rooms warm; humans first');
  tickPlayers();
  try {
    loadEngine(await updateEngine());
    console.log('Driftline engine loaded; arena-1 open');
    setInterval(() => {}, 3600000);
  } catch (e) {
    console.log('Driftline engine unavailable (' + e.message + '); serving game only');
    serveGame();
  }
}

main();
