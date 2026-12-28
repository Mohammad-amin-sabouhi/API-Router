/* API Router v3 — Node self-host tests: upstream proxy (CONNECT), relay,
   Cloudflare Tunnel manager (fake cloudflared), system info, CLI. */
import { spawn, spawnSync } from 'child_process';
import http from 'http';
import net from 'net';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';

const NODE_DIR = fileURLToPath(new URL('../node', import.meta.url));
let PASS = 0, FAIL = 0;
const ok = (cond, name) => { if (cond) { PASS++; console.log('  ✓', name); } else { FAIL++; console.error('  ✗ FAIL:', name); } };

const PORT = 18793, UP_PORT = 19103, PROXY_PORT = 19104;
const DATA_DIR = path.join(os.tmpdir(), 'api-router-v3-node-' + Date.now());
fs.mkdirSync(path.join(DATA_DIR, 'bin'), { recursive: true });

/* ---------- mock upstream ---------- */
const upstream = http.createServer((req, res) => {
  let body = '';
  req.on('data', c => body += c);
  req.on('end', () => {
    const j = body ? JSON.parse(body) : {};
    if (req.url === '/v1/models') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ object: 'list', data: [{ id: 'v3-mock' }] }));
    }
    const seed = j.messages && j.messages[0] ? String(j.messages[0].content).slice(0, 20) : '';
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      id: 'chatcmpl-v3', object: 'chat.completion', model: j.model,
      choices: [{ index: 0, message: { role: 'assistant', content: 'V3-PONG:' + seed }, finish_reason: 'stop' }],
      usage: { prompt_tokens: 5, completion_tokens: 3, total_tokens: 8 },
    }));
  });
});

/* ---------- tiny HTTP CONNECT proxy ---------- */
let proxyConnects = 0;
const proxy = http.createServer((req, res) => { res.writeHead(405); res.end(); });
proxy.on('connect', (req, clientSocket, head) => {
  proxyConnects++;
  const [host, portStr] = String(req.url).split(':');
  const port = parseInt(portStr, 10) || 80;
  const serverSocket = net.connect(port, host, () => {
    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head && head.length) serverSocket.write(head);
    serverSocket.pipe(clientSocket);
    clientSocket.pipe(serverSocket);
  });
  serverSocket.on('error', () => { try { clientSocket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n'); } catch {} });
  clientSocket.on('error', () => { try { serverSocket.destroy(); } catch {} });
});

/* ---------- fake cloudflared binary ---------- */
const argsLog = path.join(DATA_DIR, 'fake-args.txt');
const fakeJs = path.join(DATA_DIR, 'bin', 'fake-cloudflared.js');
fs.writeFileSync(fakeJs, `
const fs = require('fs');
fs.appendFileSync(${JSON.stringify(argsLog)}, process.argv.slice(2).join(' ') + '\\n');
console.error('INF |  https://fake-tunnel-123.trycloudflare.com  |');
setInterval(() => {}, 1000);
`);
let fakeBin;
if (process.platform === 'win32') {
  fakeBin = path.join(DATA_DIR, 'bin', 'fake-cloudflared.cmd');
  fs.writeFileSync(fakeBin, `@echo off\r\n"${process.execPath}" "${fakeJs}" %*\r\n`);
} else {
  fakeBin = path.join(DATA_DIR, 'bin', 'fake-cloudflared');
  fs.writeFileSync(fakeBin, `#!/bin/sh\nexec "${process.execPath}" "${fakeJs}" "$@"\n`);
  fs.chmodSync(fakeBin, 0o755);
}

const api = async (method, p, { body, headers } = {}) => {
  const res = await fetch('http://127.0.0.1:' + PORT + p, {
    method,
    headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...(headers || {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { res, json, text };
};

await new Promise(r => upstream.listen(UP_PORT, '127.0.0.1', r));
await new Promise(r => proxy.listen(PROXY_PORT, '127.0.0.1', r));

/* ---------- CLI checks ---------- */
{
  const v = spawnSync(process.execPath, ['server.js', '--version'], { cwd: NODE_DIR, encoding: 'utf8' });
  ok(v.status === 0 && v.stdout.trim() === '3.2.0', 'CLI --version prints 3.2.0');
  const h = spawnSync(process.execPath, ['server.js', '--help'], { cwd: NODE_DIR, encoding: 'utf8' });
  ok(h.status === 0 && h.stdout.includes('--tunnel') && h.stdout.includes('HTTPS_PROXY'), 'CLI --help lists tunnel + proxy options');
}

/* ---------- boot the gateway with proxy + relay + fake cloudflared ---------- */
const proc = spawn(process.execPath, ['server.js'], {
  cwd: NODE_DIR,
  env: {
    ...process.env, PORT: String(PORT), HOST: '127.0.0.1', DATA_DIR,
    HTTPS_PROXY: 'http://127.0.0.1:' + PROXY_PORT,
    NO_PROXY: '',
    RELAY_TOKEN: 'node-relay-secret',
    RELAY_ALLOW_PRIVATE: '1',
    CLOUDFLARED_BIN: fakeBin,
  },
  stdio: ['ignore', 'pipe', 'pipe'],
});
let srvOut = '';
proc.stdout.on('data', d => { srvOut += String(d); if (process.env.VERBOSE) process.stdout.write('[srv] ' + d); });
proc.stderr.on('data', d => { const t = String(d); if (!/ExperimentalWarning|trace-warnings/.test(t)) process.stderr.write('[srv-err] ' + t); });
const waitBoot = () => new Promise((resolve, reject) => {
  let n = 0;
  const t = setInterval(async () => {
    try {
      const r = await fetch('http://127.0.0.1:' + PORT + '/healthz');
      if (r.ok) { clearInterval(t); resolve(); return; }
    } catch {}
    if (++n > 60) { clearInterval(t); reject(new Error('boot timeout')); }
  }, 250);
});
await waitBoot();

try {
  console.log('== v3 node: health / system ==');
  let r = await api('GET', '/healthz');
  ok(r.json && r.json.ok && r.json.runtime === 'node' && r.json.tunnel === 'managed' && r.json.relay === true, 'healthz reports node runtime + tunnel + relay');

  r = await api('POST', '/api/admin/setup', { body: { password: 'v3nodepass' } });
  ok(r.res.status === 200, 'setup ok');
  const COOKIE = (r.res.headers.get('set-cookie') || '').split(';')[0];
  const H = { 'X-API-Panel-Admin': '1', Cookie: COOKIE };

  r = await api('GET', '/api/admin/system', { headers: H });
  ok(r.json.ok && r.json.runtime === 'node' && r.json.node === process.version, 'system: runtime + node version');
  ok(r.json.proxy && r.json.proxy.port === PROXY_PORT && r.json.proxy.protocol === 'http', 'system: proxy info detected');
  ok(r.json.tunnel && r.json.tunnel.binary && r.json.tunnel.binary.found === true, 'system: tunnel binary detected');

  console.log('== v3 node: upstream through HTTP CONNECT proxy ==');
  r = await api('POST', '/api/admin/providers', { headers: H, body: {
    name: 'LocalMock', preset: 'custom', type: 'openai', baseUrl: 'http://127.0.0.1:' + UP_PORT,
    keys: 'sk-v3-node', models: 'v3-mock',
  }});
  ok(r.json.ok, 'provider created');
  r = await api('POST', '/api/admin/keys', { headers: H, body: { name: 'v3-key' } });
  const KEY = r.json.key.key;
  const auth = { Authorization: 'Bearer ' + KEY, 'Content-Type': 'application/json' };
  const before = proxyConnects;
  r = await api('POST', '/v1/chat/completions', { headers: auth, body: { model: 'v3-mock', messages: [{ role: 'user', content: 'via-proxy' }] } });
  ok(r.res.status === 200 && r.json.choices[0].message.content === 'V3-PONG:via-proxy', 'chat works through proxy-aware fetch');
  ok(proxyConnects > before, 'upstream call went through the CONNECT proxy (' + proxyConnects + ' tunnels)');

  console.log('== v3 node: relay endpoint + client mode ==');
  r = await api('POST', '/api/relay', { headers: { 'X-Relay-Token': 'node-relay-secret' }, body: {
    url: 'http://127.0.0.1:' + UP_PORT + '/v1/chat/completions', method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer sk-x' },
    body: JSON.stringify({ model: 'v3-mock', messages: [{ role: 'user', content: 'relay-direct' }] }),
  }});
  ok(r.res.status === 200 && r.json.choices[0].message.content === 'V3-PONG:relay-direct', 'node /api/relay forwards to upstream');
  r = await api('POST', '/api/relay', { headers: { 'X-Relay-Token': 'wrong' }, body: { url: 'http://127.0.0.1:' + UP_PORT } });
  ok(r.res.status === 401 && r.res.headers.get('x-relay-error') === '1', 'node relay rejects wrong token');
  /* engine client mode: route upstream calls through its own relay */
  r = await api('PUT', '/api/admin/settings', { headers: H, body: { relayEnabled: true, relayUrl: 'http://127.0.0.1:' + PORT, relayToken: 'node-relay-secret' } });
  ok(r.json.ok && r.json.settings.relayEnabled === true, 'relay settings saved');
  r = await api('POST', '/v1/chat/completions', { headers: auth, body: { model: 'v3-mock', messages: [{ role: 'user', content: 'via-self-relay' }] } });
  ok(r.res.status === 200 && r.json.choices[0].message.content === 'V3-PONG:via-self-relay', 'chat routed through relay client mode');
  r = await api('POST', '/api/admin/relay/test', { headers: H, body: { target: 'http://127.0.0.1:' + UP_PORT + '/v1/models' } });
  ok(r.json.ok === true && r.json.status === 200, 'relay test endpoint ok: ' + JSON.stringify(r.json));
  await api('PUT', '/api/admin/settings', { headers: H, body: { relayEnabled: false, relayUrl: '', relayToken: '' } });

  console.log('== v3 node: Cloudflare Tunnel manager ==');
  r = await api('GET', '/api/admin/tunnel', { headers: H });
  ok(r.json.ok && r.json.available === true && r.json.running === false, 'tunnel status available, not running');
  ok(r.json.binary && r.json.binary.found === true, 'tunnel binary found (CLOUDFLARED_BIN)');
  r = await api('POST', '/api/admin/tunnel', { headers: H, body: { action: 'start', config: { mode: 'quick', autoDownload: false } } });
  ok(r.json.ok && r.json.running === true, 'tunnel start (quick mode)');
  let url = '';
  for (let i = 0; i < 20; i++) {
    await new Promise(res => setTimeout(res, 150));
    const st = await api('GET', '/api/admin/tunnel', { headers: H });
    url = st.json.url || '';
    if (url) break;
  }
  ok(url === 'https://fake-tunnel-123.trycloudflare.com', 'tunnel public URL parsed from cloudflared output: ' + url);
  const quickArgs = fs.existsSync(argsLog) ? fs.readFileSync(argsLog, 'utf8').trim().split('\n').pop() : '';
  ok(quickArgs.includes('--protocol http2'), 'quick tunnel defaults to HTTP/2 transport (works when QUIC/UDP is blocked)');
  r = await api('POST', '/api/admin/tunnel', { headers: H, body: { action: 'stop' } });
  ok(r.json.ok && r.json.running === false, 'tunnel stop');
  r = await api('POST', '/api/admin/tunnel', { headers: H, body: { action: 'start', config: { mode: 'token', token: 'tok-abc-123', url: 'https://ai.example.com', autoDownload: false } } });
  ok(r.json.ok && r.json.running === true && r.json.url === 'https://ai.example.com', 'tunnel start (named token mode) with custom url');
  let argsText = '';
  for (let i = 0; i < 30; i++) {
    await new Promise(res => setTimeout(res, 100));
    argsText = fs.existsSync(argsLog) ? fs.readFileSync(argsLog, 'utf8') : '';
    if (argsText.includes('--token tok-abc-123')) break;
  }
  ok(argsText.includes('--token tok-abc-123'), 'named tunnel passes --token to cloudflared');
  ok(argsText.includes('--protocol http2'), 'named tunnel also defaults to HTTP/2 transport');
  r = await api('POST', '/api/admin/tunnel', { headers: H, body: { action: 'stop' } });
  ok(r.json.ok && r.json.running === false, 'tunnel stopped after token mode');
  r = await api('POST', '/api/admin/tunnel', { headers: H, body: { action: 'start', config: { mode: 'quick', autoDownload: false, customArgs: '--protocol quic' } } });
  ok(r.json.ok && r.json.running === true, 'tunnel start with custom protocol override');
  let quicArgs = '';
  for (let i = 0; i < 30; i++) {
    await new Promise(res => setTimeout(res, 100));
    quicArgs = fs.existsSync(argsLog) ? fs.readFileSync(argsLog, 'utf8').trim().split('\n').pop() : '';
    if (quicArgs.includes('--protocol quic')) break;
  }
  ok(quicArgs.includes('--protocol quic') && !quicArgs.includes('--protocol http2'), 'customArgs --protocol quic overrides the HTTP/2 default');
  r = await api('POST', '/api/admin/tunnel', { headers: H, body: { action: 'stop' } });
  ok(r.json.ok && r.json.running === false, 'tunnel stopped after custom protocol test');
  const cfgFile = path.join(DATA_DIR, 'tunnel.json');
  ok(fs.existsSync(cfgFile) && JSON.parse(fs.readFileSync(cfgFile, 'utf8')).enabled === false, 'tunnel config persisted (enabled=false)');

  console.log('== v3 node: proxy_fetch unit ==');
  const { parseProxy, createProxyFetch } = await import('../node/proxy_fetch.js');
  const p1 = parseProxy('socks5://127.0.0.1:1080');
  ok(p1 && p1.protocol === 'socks5:' && p1.port === 1080, 'parseProxy handles socks5://');
  const p2 = parseProxy('127.0.0.1:8080');
  ok(p2 && p2.protocol === 'http:' && p2.port === 8080, 'parseProxy defaults to http://');
  ok(createProxyFetch({}) === null, 'createProxyFetch returns null without proxy env');
} finally {
  try { proc.kill('SIGINT'); } catch {}
  await new Promise(res => { proc.on('exit', res); setTimeout(res, 2500); });
  try { proc.kill('SIGKILL'); } catch {}
  upstream.close();
  proxy.close();
  try { fs.rmSync(DATA_DIR, { recursive: true, force: true }); } catch {}
}

console.log(`\n===== V3 NODE RESULT: ${PASS} passed, ${FAIL} failed =====`);
process.exit(FAIL ? 1 : 0);
