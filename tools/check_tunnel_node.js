// The Node launcher makes the same tunnel decision as the Python one.
//
// Both launchers ship, both read the same variables, and both have to agree with
// the core -- so the table here is the same table check_tunnel_default.py drives
// against the Python side.
//
// Run: node tools/check_tunnel_node.js
'use strict';

const path = require('path');
const Module = require('module');

// The launcher requires koffi and fzstd at the top of the file, because it needs
// them to map a module. This test never maps one -- it only asks which way the
// tunnel switch points -- so the two are stubbed when they are not installed,
// and the real ones are used when they are.
const STUBS = {
    koffi: { load: () => ({ func: () => () => null }) },
    fzstd: { decompress: () => Buffer.alloc(0) },
};
const realLoad = Module._load;
Module._load = function (request, parent, isMain) {
    if (Object.prototype.hasOwnProperty.call(STUBS, request)) {
        try {
            return realLoad.call(this, request, parent, isMain);
        } catch (e) {
            return STUBS[request];
        }
    }
    return realLoad.call(this, request, parent, isMain);
};

const launcher = require(path.join(__dirname, '..', 'launcher', 'node', 'classic', 'index.js'));

const KEYS = ['TUNNEL_ENABLE', 'TUNNEL_SECRET', 'PUBLIC_HOST', 'ARGO_DOMAIN',
    'OFFLINE_MODE', 'DISABLE_ARGO', 'TUNNEL_MODE', 'LINK_MODE',
    'PYKIT_NO_EGRESS'];

let failed = 0;

function check(name, got, want) {
    if (got === want) {
        console.log('PASS  %s', name.padEnd(52));
    } else {
        console.log('FAIL  %s  got %s, want %s', name.padEnd(52), got, want);
        failed += 1;
    }
}

function clearEnv() {
    for (const k of KEYS) delete process.env[k];
}

// (label, env, wantTunnel, wantNoEgress)
const CASES = [
    ['nothing set (the default)', {}, false, true],
    ['TUNNEL_ENABLE=1', { TUNNEL_ENABLE: '1' }, true, false],
    ['TUNNEL_ENABLE=0', { TUNNEL_ENABLE: '0' }, false, true],
    ['TUNNEL_SECRET set', { TUNNEL_SECRET: 'tok' }, true, false],
    ['PUBLIC_HOST set', { PUBLIC_HOST: 'a.example' }, true, false],
    ['ARGO_DOMAIN set', { ARGO_DOMAIN: 'a.example' }, true, false],
    ['OFFLINE_MODE wins over enable',
        { OFFLINE_MODE: 'true', TUNNEL_ENABLE: '1' }, false, true],
    // LINK_MODE 已经删掉了。它还留在环境里的时候必须完全不起作用：
    // 设成 off 也不能压掉 TUNNEL_ENABLE=1，否则一个老部署升级后隧道会莫名消失。
    ['LINK_MODE=off 被忽略',
        { LINK_MODE: 'off', TUNNEL_ENABLE: '1' }, true, false],
    ['LINK_MODE=on 被忽略', { LINK_MODE: 'on' }, false, true],
    ['DISABLE_ARGO wins over enable',
        { DISABLE_ARGO: '1', TUNNEL_ENABLE: '1' }, false, true],
    ['TUNNEL_MODE=off wins over enable',
        { TUNNEL_MODE: 'off', TUNNEL_ENABLE: '1' }, false, true],
    ['TUNNEL_MODE=quick no veto',
        { TUNNEL_MODE: 'quick', TUNNEL_ENABLE: '1' }, true, false],
];

for (const [label, env, wantTunnel, wantNoEgress] of CASES) {
    clearEnv();
    for (const [k, v] of Object.entries(env)) process.env[k] = v;
    check(`${label} -> tunnel=${wantTunnel}`, launcher.tunnelRequested(), wantTunnel);
    check(`${label} -> no_egress=${wantNoEgress}`, launcher.noEgress(), wantNoEgress);
}

// applyDefaults must publish a file constant and must not overwrite the
// environment.
clearEnv();
launcher.applyDefaults();
check('applyDefaults publishes the default TUNNEL_ENABLE=1',
    process.env.TUNNEL_ENABLE, '1');

clearEnv();
process.env.TUNNEL_ENABLE = '0';
launcher.applyDefaults();
check('applyDefaults leaves an existing variable alone',
    process.env.TUNNEL_ENABLE, '0');

// watcher on 路径必经 hardOff 门（静态断言）。
{
    const fs = require('fs');
    const src = fs.readFileSync(path.join(__dirname, '..', 'launcher',
        'node', 'classic', 'index.js'), 'utf8');
    const watcher = src.slice(src.indexOf('relayWantWatcher'));
    check('watcher on gated by tunnelHardOff',
        watcher.slice(0, watcher.indexOf('startConnector'))
            .includes('tunnelHardOff()'), true);
    clearEnv();
    process.env.DISABLE_ARGO = '1';
    check('tunnelHardOff sees DISABLE_ARGO', launcher.tunnelHardOff(), true);
    clearEnv();
}
console.log('\n%d failed', failed);
process.exit(failed ? 1 : 0);
