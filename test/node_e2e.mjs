/* Node.js self-host e2e — boots server.js on a port with a local mock
   upstream and exercises the full stack (D1 file, admin, chat, SSE). */
import { spawn, spawnSync } from 'child_process';
import http from 'http';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { fileURLToPath } from 'url';

const NODE_DIR = fileURLToPath(new URL('../node', import.meta.url));

let PASS = 0, FAIL = 0;
const ok = (cond, name) => { if (cond) { PASS++; console.log('  ✓', name); } else { FAIL++; console.error('  ✗ FAIL:', name); } };

const PORT = 18791, UP_PORT = 19101;
const DATA_DIR = path.join(os.tmpdir(), 'api-router-node-test-' + Date.now());

/* ---------- mock upstream (plain Node http) ---------- */
const upstream = http.createServer((req, res) => {
  let body = '';
  req.on('data', c => body += c);
  req.on('end', () => {
    const j = body ? JSON.parse(body) : {};
    if (req.url === '/v1/models') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ object: 'list', data: [{ id: 'mock-gpt-4o' }, { id: 'mock-chat-tiny' }, { id: 'mock-vl-8b' }] }));
    }
    if (req.url === '/v1/chat/completions' && j.stream) {
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      res.write('data: ' + JSON.stringify({ id: 'x', object: 'chat.completion.chunk', model: j.model, choices: [{ index: 0, delta: { content: 'NODE-STREAM-' } }] }) + '\n\n');
      res.write('data: ' + JSON.stringify({ id: 'x', object: 'chat.completion.chunk', model: j.model, choices: [{ index: 0, delta: { content: 'OK' } }] }) + '\n\n');
      res.write('data: ' + JSON.stringify({ id: 'x', object: 'chat.completion.chunk', model: j.model, choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] }) + '\n\n');
      res.write('data: ' + JSON.stringify({ id: 'x', choices: [], usage: { prompt_tokens: 7, completion_tokens: 2, total_tokens: 9 } }) + '\n\n');
      res.write('data: [DONE]\n\n');
      return res.end();
    }
    const seed = j.messages && j.messages[0] ? String(j.messages[0].content).slice(0, 20) : '';
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      id: 'chatcmpl-node', object: 'chat.completion', model: j.model,
      choices: [{ index: 0, message: { role: 'assistant', content: 'NODE-PONG:' + seed }, finish_reason: 'stop' }],
      usage: { prompt_tokens: 9, completion_tokens: 4, total_tokens: 13 },
    }));
  });
});

const api = async (method, p, { body, headers, raw, redirect } = {}) => {
  const res = await fetch('http://127.0.0.1:' + PORT + p, {
    method,
    headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...(headers || {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
    redirect: redirect || 'follow',
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { }
  return { res, json, text };
};

await new Promise(r => upstream.listen(UP_PORT, '127.0.0.1', r));
console.log('mock upstream ready :', UP_PORT);

/* ---------- boot the gateway ---------- */
const proc = spawn(process.execPath, ['server.js'], {
  cwd: NODE_DIR,
  env: { ...process.env, PORT: String(PORT), HOST: '127.0.0.1', DATA_DIR },
  stdio: ['ignore', 'pipe', 'pipe'],
});
proc.stdout.on('data', d => process.env.VERBOSE && process.stdout.write('[srv] ' + d));
proc.stderr.on('data', d => { const t = String(d); if (!/ExperimentalWarning|warning/.test(t)) process.stderr.write('[srv-err] ' + t); });
const waitBoot = () => new Promise((resolve, reject) => {
  let n = 0;
  const t = setInterval(async () => {
    try {
      const r = await fetch('http://127.0.0.1:' + PORT + '/healthz');
      if (r.ok) { clearInterval(t); resolve(); return; }
    } catch { }
    if (++n > 40) { clearInterval(t); reject(new Error('boot timeout')); }
  }, 250);
});
await waitBoot();
console.log('gateway ready :', PORT);

try {
  console.log('== node e2e: api-router shortcut behavior ==');
  const dup = spawnSync(process.execPath, ['server.js', '--no-update', '--no-proxy'], {
    cwd: NODE_DIR, env: { ...process.env, PORT: String(PORT), HOST: '127.0.0.1', DATA_DIR }, encoding: 'utf8', timeout: 15000,
  });
  ok(dup.status === 0 && /already running/.test((dup.stdout || '') + (dup.stderr || '')), 'second start on the same port detects the running panel and exits cleanly');

  console.log('== node e2e: health & pages ==');
  let r = await api('GET', '/healthz');
  ok(r.json && r.json.ok === true && r.json.app === 'API Router' && r.json.db === true, 'healthz ok (db file bound)');
  r = await api('GET', '/', { redirect: 'manual' });
  ok(r.res.status === 302 && r.res.headers.get('location') === '/admin', 'Node root redirects straight to the admin panel (no public landing page)');
  r = await api('GET', '/index.html', { redirect: 'manual' });
  ok(r.res.status === 302 && r.res.headers.get('location') === '/admin', 'Node /index.html also redirects to the admin panel');
  r = await api('GET', '/');
  ok(r.res.status === 200 && r.text.includes('API ROUTER'), 'following / lands on the admin SPA');
  r = await api('GET', '/admin');
  ok(r.res.status === 200 && r.text.includes('API ROUTER'), 'admin SPA served');

  console.log('== node e2e: setup & admin ==');
  r = await api('POST', '/api/admin/setup', { body: { password: 'nodepass123' } });
  ok(r.res.status === 200 && /gp_admin=/.test(r.res.headers.get('set-cookie') || ''), 'setup + session cookie');
  const COOKIE = (r.res.headers.get('set-cookie') || '').split(';')[0];
  const H = { 'X-API-Panel-Admin': '1', Cookie: COOKIE };

  r = await api('GET', '/api/admin/providers', { headers: H });
  ok(r.json.ok && r.json.providers.length === 1 && r.json.providers[0].preset === 'pollinations', 'auto free channel created: ' + JSON.stringify((r.json.providers||[]).map(p=>p.preset)));
  r = await api('GET', '/api/playground/models');
  ok(r.json.ok && r.json.models.includes('openai-fast'), 'playground free models listed');

  r = await api('POST', '/api/admin/providers', { headers: H, body: {
    name: 'LocalMock', preset: 'custom', type: 'openai', baseUrl: 'http://127.0.0.1:' + UP_PORT,
    keys: 'sk-node-upstream', models: 'mock-gpt-4o',
  }});
  ok(r.json.ok, 'provider created against local mock');
  r = await api('POST', '/api/admin/providers/' + r.json.provider.id + '/test', { headers: H, body: { saveModels: true } });
  ok(r.json.ok && r.json.result.status === 'valid' && r.json.result.modelCount >= 1, 'channel test fetched models over http');

  r = await api('POST', '/api/admin/keys', { headers: H, body: { name: 'node-key' } });
  ok(r.json.ok && r.json.key.key.startsWith('sk-gp-'), 'virtual key issued');
  const KEY = r.json.key.key;
  const auth = { Authorization: 'Bearer ' + KEY, 'Content-Type': 'application/json' };

  console.log('== node e2e: chat + stream ==');
  r = await api('POST', '/v1/chat/completions', { headers: auth, body: { model: 'mock-gpt-4o', messages: [{ role: 'user', content: 'node-e2e' }] } });
  ok(r.res.status === 200 && r.json.choices[0].message.content === 'NODE-PONG:node-e2e', 'chat routed through node gateway');

  r = await api('POST', '/v1/chat/completions', { headers: auth, body: { model: 'mock-gpt-4o', stream: true, messages: [{ role: 'user', content: 's' }] } });
  ok(r.res.status === 200 && (r.res.headers.get('content-type') || '').includes('event-stream'), 'SSE content-type');
  ok(r.text.includes('NODE-STREAM-') && r.text.includes('[DONE]'), 'SSE body streamed through Node');

  console.log('== node e2e: smart routing (model intelligence) ==');
  r = await api('POST', '/api/admin/providers', { headers: H, body: {
    name: 'MockIntel', preset: 'custom', type: 'openai', baseUrl: 'http://127.0.0.1:' + UP_PORT,
    keys: 'sk-intel', models: 'mock-chat-tiny\nmock-vl-8b',
  }});
  ok(r.json.ok, 'intel provider created');
  r = await api('POST', '/v1/chat/completions', { headers: auth, body: { model: 'mock-chat-tiny', messages: [
    { role: 'user', content: [{ type: 'text', text: 'see this' }, { type: 'image_url', image_url: { url: 'data:image/png;base64,iVBOR' } }] },
  ] } });
  ok(r.res.status === 200, 'vision request served through the node gateway');
  ok((r.res.headers.get('x-api-panel-swap') || '').includes('mock-vl-8b'), 'smart swap engaged the vision model: ' + (r.res.headers.get('x-api-panel-swap') || '(none)'));
  ok(r.json && r.json.choices && r.json.choices[0].message.content.startsWith('NODE-PONG:'), 'swapped model answered');
  r = await api('GET', '/', { redirect: 'manual' });
  ok(r.res.status === 302 && r.res.headers.get('location') === '/admin', 'Node root keeps redirecting to the admin panel after setup');

  console.log('== node e2e: stats & persistence ==');
  r = await api('GET', '/api/admin/stats?days=7', { headers: H });
  ok(r.json.ok && r.json.totals.requests >= 2, 'stats recorded (requests=' + r.json.totals.requests + ')');
  r = await api('GET', '/api/public/stats');
  ok(r.json.ok && r.json.freeModels.includes('openai-fast') && Array.isArray(r.json.health), 'public stats with freeModels + health');

  /* ApiPad import on node */
  r = await api('POST', '/api/admin/import-apipad', { headers: H, body: { raw: JSON.stringify({
    app: 'apipad', version: 2,
    providers: [{ name: 'Pad Import', baseUrl: 'http://127.0.0.1:' + UP_PORT + '/v1', auth: 'bearer', keys: [{ label: 'pad1', value: 'sk-pad-node' }] }],
  })}});
  ok(r.json.ok && r.json.keys === 1 && r.json.providers === 0, 'apipad import merged into the same channel');

  /* restart persistence: kill, reboot on the same DATA_DIR, data must survive */
  await new Promise(resolve => { proc.kill('SIGINT'); proc.on('exit', resolve); setTimeout(resolve, 3000); });
  const proc2 = spawn(process.execPath, ['server.js'], {
    cwd: NODE_DIR,
    env: { ...process.env, PORT: String(PORT), HOST: '127.0.0.1', DATA_DIR },
    stdio: ['ignore', 'ignore', 'inherit'],
  });
  await waitBoot();
  r = await api('POST', '/api/admin/login', { body: { password: 'nodepass123' } });
  ok(r.res.status === 200, 'login after restart (password persisted in SQLite)');
  const COOKIE2 = (r.res.headers.get('set-cookie') || '').split(';')[0];
  r = await api('GET', '/api/admin/providers', { headers: { 'X-API-Panel-Admin': '1', Cookie: COOKIE2 } });
  ok(r.json.ok && r.json.providers.length === 3, 'providers persisted across restart (SQLite file): ' + r.json.providers.length);
  r = await api('POST', '/v1/chat/completions', { headers: auth, body: { model: 'mock-gpt-4o', messages: [{ role: 'user', content: 'again' }] } });
  ok(r.res.status === 200 && r.json.choices[0].message.content === 'NODE-PONG:again', 'chat works after restart');
  proc2.kill('SIGINT');
} finally {
  try { proc.kill('SIGKILL'); } catch { }
  upstream.close();
  try { fs.rmSync(DATA_DIR, { recursive: true, force: true }); } catch { }
}

console.log(`\n===== NODE E2E RESULT: ${PASS} passed, ${FAIL} failed =====`);
process.exit(FAIL ? 1 : 0);
