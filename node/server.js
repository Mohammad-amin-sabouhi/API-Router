#!/usr/bin/env node
/* =====================================================================
   API Router v3 — Node.js server (self-host: your server or your PC)
   ---------------------------------------------------------------------
   Runs the exact same engine as the Cloudflare Worker build — the same
   public site, admin panel, smart routing, playground and API.

   Run:    node server.js [--port 8787] [--host 0.0.0.0] [--data ./data]
                          [--tunnel] [--open] [--no-proxy] [--no-update]
   Env:    PORT=8787  HOST=0.0.0.0  DATA_DIR=./data  ADMIN_PASSWORD=…
           HTTPS_PROXY / HTTP_PROXY / ALL_PROXY / NO_PROXY  (upstream proxy)
           TUNNEL=1  TUNNEL_TOKEN=…  CLOUDFLARED_BIN=…      (Cloudflare Tunnel)
           RELAY_TOKEN=…                                    (this node as relay)
           UPDATE_CHECK=0  UPDATE_AUTO=0  UPDATE_INTERVAL_HOURS=6
           UPDATE_REPO=owner/repo  UPDATE_BRANCH=main       (self-update)
   Needs:  Node.js >= 22.5  (zero npm dependencies)
   ===================================================================== */
'use strict';
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { Readable } = require('stream');

/* ---------- CLI arguments ---------- */
function parseArgs(argv) {
  const out = { port: null, host: null, data: null, tunnel: false, open: false, noProxy: false, noUpdate: false, update: false, help: false, version: false, tunnelToken: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--port' || a === '-p') out.port = argv[++i];
    else if (a.startsWith('--port=')) out.port = a.slice(7);
    else if (a === '--host' || a === '-H') out.host = argv[++i];
    else if (a.startsWith('--host=')) out.host = a.slice(7);
    else if (a === '--data' || a === '-d') out.data = argv[++i];
    else if (a.startsWith('--data=')) out.data = a.slice(7);
    else if (a === '--tunnel') out.tunnel = true;
    else if (a === '--tunnel-token') out.tunnelToken = argv[++i];
    else if (a.startsWith('--tunnel-token=')) out.tunnelToken = a.slice(15);
    else if (a === '--open') out.open = true;
    else if (a === '--no-proxy') out.noProxy = true;
    else if (a === '--no-update') out.noUpdate = true;
    else if (a === '--update') out.update = true;
    else if (a === '--help' || a === '-h') out.help = true;
    else if (a === '--version' || a === '-v') out.version = true;
  }
  return out;
}
const ARGS = parseArgs(process.argv.slice(2));
if (ARGS.noUpdate) process.env.UPDATE_CHECK = '0';
const PKG = (() => { try { return require('./package.json'); } catch { return { version: '3.3.0' }; } })();

if (ARGS.help) {
  console.log(`
API Router v${PKG.version} — self-hosted LLM gateway (zero dependencies)

Usage: node server.js [options]
       api-router [options]   (after the quick installer — starts and opens the panel)

Options:
  -p, --port <n>          HTTP port (default 8787, env PORT)
  -H, --host <addr>       Bind address (default 0.0.0.0, env HOST)
  -d, --data <dir>        Data directory for SQLite + tunnel config (default ./data)
      --tunnel            Start a Cloudflare Tunnel on boot (quick tunnel by default)
      --tunnel-token <t>  Named Cloudflare Tunnel token (stable custom hostname)
      --open              Open the admin panel in the default browser
      --no-proxy          Ignore HTTPS_PROXY/HTTP_PROXY/ALL_PROXY env vars
      --no-update         Disable automatic update checks (GitHub)
      --update            Check GitHub, apply an update if available, then exit
  -v, --version           Print version
  -h, --help              Show this help

Environment:
  ADMIN_PASSWORD          Admin panel password (otherwise set on first visit)
  HTTPS_PROXY / HTTP_PROXY / ALL_PROXY / NO_PROXY
                          Route upstream provider calls through an HTTP or SOCKS5 proxy
  TUNNEL=1                Same as --tunnel
  TUNNEL_TOKEN            Named Cloudflare Tunnel token
  CLOUDFLARED_BIN         Path to an existing cloudflared binary
  RELAY_TOKEN             Enable /api/relay on this node (shared secret)
  UPDATE_CHECK=0          Disable automatic update checks
  UPDATE_AUTO=0           Check only; never auto-apply or auto-restart
  UPDATE_INTERVAL_HOURS=6 Periodic update check interval
  UPDATE_REPO / UPDATE_BRANCH
                          GitHub repo and branch to update from
`);
  process.exit(0);
}
if (ARGS.version) { console.log(PKG.version); process.exit(0); }

const PORT = parseInt(ARGS.port || process.env.PORT || '8787', 10) || 8787;
const HOST = ARGS.host || process.env.HOST || '0.0.0.0';
const DATA_DIR = ARGS.data ? path.resolve(ARGS.data) : (process.env.DATA_DIR || path.join(__dirname, 'data'));
const DB_FILE = path.join(DATA_DIR, 'router.db');
const MAX_BODY = 100 * 1024 * 1024; /* 100MB cap (audio/images uploads) */
if (ARGS.tunnel) process.env.TUNNEL = '1';
if (ARGS.tunnelToken) process.env.TUNNEL_TOKEN = ARGS.tunnelToken;

/* --update: check GitHub, apply an update if available, then exit (no server) */
if (ARGS.update) {
  const { createUpdater } = require('./updater.js');
  const up = createUpdater({ appDir: __dirname, dataDir: DATA_DIR, env: process.env, log: (m) => console.log(m) });
  (async () => {
    const st = await up.check();
    if (st.lastError) { console.error('update check failed: ' + st.lastError); process.exit(1); }
    if (!st.available) {
      console.log(`Already up to date: v${st.current.version}${st.current.commit ? ' (' + st.current.commit.slice(0, 7) + ')' : ''}`);
      process.exit(0);
    }
    console.log(`Updating v${st.current.version} → v${st.latest.version}${st.latest.commit ? ' (' + st.latest.commit.slice(0, 7) + ')' : ''}…`);
    const res = await up.apply();
    console.log(res.updated ? `Updated to v${up.status().current.version}` : 'No changes applied');
    process.exit(res.updated ? 0 : 1);
  })().catch((e) => { console.error('update failed: ' + String((e && e.message) || e)); process.exit(1); });
  return;
}

const worker = require('./core.js');

/* =====================================================================
   D1-compatible database over node:sqlite (persistent file).
   Mirrors the Cloudflare D1 binding API used by the engine:
   prepare(sql).bind(...).first() / .all() / .run()
   ===================================================================== */
class FileD1 {
  constructor(file) {
    let DatabaseSync;
    try { ({ DatabaseSync } = require('node:sqlite')); } catch {
      throw new Error('node:sqlite not available — use Node.js 22.5+ (Node 24 recommended)');
    }
    this.db = new DatabaseSync(file || ':memory:');
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA busy_timeout = 5000;');
  }
  prepare(sql) {
    return new FileStmt(this.db, sql);
  }
}
class FileStmt {
  constructor(db, sql) {
    this.db = db;
    this.sql = sql;
    this.params = [];
  }
  bind(...args) {
    const c = new FileStmt(this.db, this.sql);
    c.params = args;
    return c;
  }
  async run() {
    const stmt = this.db.prepare(this.sql);
    const info = stmt.run(...this.params);
    return { success: true, meta: { changes: info.changes, last_row_id: Number(info.lastInsertRowid) } };
  }
  async all() {
    const stmt = this.db.prepare(this.sql);
    const rows = stmt.all(...this.params);
    return { results: rows, meta: { rows_read: rows.length, rows_written: 0 } };
  }
  async first() {
    const stmt = this.db.prepare(this.sql);
    const row = stmt.get(...this.params);
    return row === undefined ? null : row;
  }
  async raw() {
    const stmt = this.db.prepare(this.sql);
    return stmt.all(...this.params);
  }
}

/* =====================================================================
   env for the worker: DB binding + runtime hooks
   ===================================================================== */
fs.mkdirSync(DATA_DIR, { recursive: true });
const ENV = { DB: new FileD1(DB_FILE) };
if (process.env.ADMIN_PASSWORD) ENV.ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
if (process.env.RELAY_TOKEN) ENV.RELAY_TOKEN = process.env.RELAY_TOKEN;
if (process.env.RELAY_ALLOW_PRIVATE) ENV.RELAY_ALLOW_PRIVATE = process.env.RELAY_ALLOW_PRIVATE;

/* ---------- upstream proxy (HTTP/HTTPS CONNECT + SOCKS5) ---------- */
let proxyFetch = null;
if (!ARGS.noProxy) {
  try {
    const { createProxyFetch } = require('./proxy_fetch.js');
    proxyFetch = createProxyFetch(process.env);
    if (proxyFetch && typeof worker.setUpstreamFetch === 'function') worker.setUpstreamFetch(proxyFetch);
  } catch (e) { console.warn('proxy fetch disabled:', e.message); }
}

/* ---------- Cloudflare Tunnel manager ---------- */
let tunnel = null;
try {
  const { createTunnelManager } = require('./tunnel.js');
  tunnel = createTunnelManager({
    port: PORT, host: HOST, dataDir: DATA_DIR, env: process.env,
    log: (msg) => console.log('  ' + msg),
  });
  ENV.__tunnel = tunnel;
} catch (e) { console.warn('tunnel manager disabled:', e.message); }

ENV.__runtime = 'node';
ENV.__nodeVersion = process.version;
ENV.__platform = process.platform;
ENV.__arch = process.arch;
ENV.__startedAt = Date.now();
ENV.__memoryMb = () => Math.round(process.memoryUsage().rss / 1048576);
ENV.__proxy = proxyFetch ? proxyFetch.proxyInfo : null;

/* ---------- self-updater (GitHub check + in-place update + restart) ---------- */
let activeRequests = 0;
let restarting = false;
let updater = null;
function restartProcess() {
  if (restarting) return false;
  restarting = true;
  let spawned = false;
  const spawnChild = () => {
    if (spawned) return;
    spawned = true;
    try {
      const { spawn } = require('child_process');
      const child = spawn(process.execPath, process.argv.slice(1), { cwd: process.cwd(), env: process.env, stdio: 'inherit' });
      child.on('error', (e) => console.error('restart failed:', e && e.message));
    } catch (e) { console.error('restart failed:', e && e.message); }
    setTimeout(() => {
      try { if (tunnel) tunnel.shutdown(); } catch { }
      process.exit(0);
    }, 250);
  };
  try {
    if (server.listening) {
      server.close(spawnChild);
      if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
      setTimeout(spawnChild, 700);
    } else spawnChild();
  } catch { spawnChild(); }
  return true;
}
try {
  const { createUpdater } = require('./updater.js');
  updater = createUpdater({
    appDir: __dirname, dataDir: DATA_DIR, env: process.env,
    fetchImpl: proxyFetch || null,
    log: (msg) => console.log('  ' + msg),
    canRestart: () => activeRequests === 0,
    restart: () => restartProcess(),
  });
  ENV.__updater = updater;
} catch (e) { console.warn('updater disabled:', e && e.message); }

/* ---------- local agent apps & local model detection (Node only) ---------- */
try {
  const { createAgentScanner } = require('./agents.js');
  ENV.__agents = createAgentScanner({ env: process.env, fetchImpl: proxyFetch || null });
} catch (e) { console.warn('agents scanner disabled:', e && e.message); }

/* waitUntil promises are collected and awaited on shutdown */
const pending = new Set();
const ctx = () => ({
  waitUntil: (p) => {
    const pr = Promise.resolve(p).catch(() => { });
    pending.add(pr);
    pr.then(() => pending.delete(pr)).catch(() => { });
  },
});

/* =====================================================================
   Node req → Web Request; worker Response → Node res
   ===================================================================== */
async function nodeToWebRequest(req) {
  const url = 'http://' + (req.headers.host || 'localhost') + req.url;
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (Array.isArray(v)) v.forEach(x => headers.append(k, x));
    else if (v != null) headers.set(k, v);
  }
  const method = req.method || 'GET';
  const hasBody = method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE';
  const init = { method, headers };
  if (hasBody) {
    const chunks = [];
    let size = 0;
    await new Promise((resolve, reject) => {
      req.on('data', c => {
        size += c.length;
        if (size > MAX_BODY) { reject(new Error('payload too large')); req.destroy(); return; }
        chunks.push(c);
      });
      req.on('end', resolve);
      req.on('error', reject);
    });
    init.body = Buffer.concat(chunks);
  }
  return new Request(url, init);
}

async function webResponseToNode(res, out) {
  const headers = {};
  /* Node's http module only accepts latin1 header values — URI-encode any
     non-ASCII bytes (e.g. a Persian provider name in X-API-Panel-Provider) */
  const enc = v => String(v).replace(/[^\x00-\x7F]/g, c => encodeURIComponent(c));
  res.headers.forEach((v, k) => {
    if (k.toLowerCase() === 'set-cookie') return;
    headers[k] = enc(v);
  });
  /* multiple Set-Cookie headers */
  const cookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
  const code = res.status;
  const head = cookies.length ? { ...headers, 'set-cookie': cookies } : headers;

  if (!res.body) {
    out.writeHead(code, head);
    out.end();
    return;
  }
  /* stream the body (SSE included) */
  out.writeHead(code, head);
  const nodeStream = Readable.fromWeb(res.body);
  nodeStream.pipe(out);
  await new Promise(resolve => {
    out.on('close', () => { try { nodeStream.destroy(); } catch { } resolve(); });
    nodeStream.on('error', () => { try { out.end(); } catch { } resolve(); });
  });
}

/* =====================================================================
   HTTP server
   ===================================================================== */
const server = http.createServer(async (req, out) => {
  activeRequests++;
  let finished = false;
  const done = () => {
    if (finished) return;
    finished = true;
    activeRequests = Math.max(0, activeRequests - 1);
    if (activeRequests === 0 && updater) { try { updater.onIdle(); } catch { } }
  };
  out.on('close', done);
  out.on('finish', done);
  try {
    const webReq = await nodeToWebRequest(req);
    const res = await worker.fetch(webReq, ENV, ctx());
    await webResponseToNode(res, out);
  } catch (e) {
    if (!out.headersSent) out.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
    out.end(JSON.stringify({ error: { message: 'gateway error: ' + String((e && e.message) || e), type: 'gateway_error' } }));
  } finally {
    done();
  }
});
server.requestTimeout = 0;      /* long SSE streams */
server.headersTimeout = 60000;
server.keepAliveTimeout = 75000;
server.maxRequestsPerSocket = 0;

/* ---------- hourly maintenance: same logic as the Worker cron ---------- */
setInterval(() => {
  worker.scheduled({}, ENV, ctx()).catch(() => { });
}, 60 * 60 * 1000);
/* warm-up: init schema + auto-provision the free channels right after boot */
worker.fetch(new Request('http://internal/api/public/stats'), ENV, ctx()).catch(() => { });
/* periodic sweep (log cleanup + auto health-check) */
setTimeout(() => { worker.scheduled({}, ENV, ctx()).catch(() => { }); }, 20 * 1000);

/* ---------- graceful shutdown ---------- */
async function shutdown() {
  try { if (updater) updater.stop(); } catch { }
  try { if (tunnel) tunnel.shutdown(); } catch { }
  try { await Promise.allSettled([...pending]); } catch { }
  try { ENV.DB.db.close(); } catch { }
  process.exit(0);
}
process.on('SIGINT', () => { console.log('\nshutting down…'); shutdown(); });
process.on('SIGTERM', () => shutdown());

function lanAddresses() {
  const out = [];
  try {
    for (const list of Object.values(os.networkInterfaces())) {
      for (const ni of list || []) {
        if (ni && ni.family === 'IPv4' && !ni.internal) out.push(ni.address);
      }
    }
  } catch { }
  return out;
}

function openBrowser(url) {
  try {
    const { spawn } = require('child_process');
    const cmd = process.platform === 'win32' ? 'cmd' : process.platform === 'darwin' ? 'open' : 'xdg-open';
    const args = process.platform === 'win32' ? ['/c', 'start', '', url] : [url];
    const child = spawn(cmd, args, { stdio: 'ignore', detached: true, windowsHide: true });
    child.on('error', () => { /* no browser / xdg-open on this machine */ });
    child.unref();
  } catch { /* best effort */ }
}

function portInUse() {
  console.error(`\n  Port ${PORT} is already in use. Try: node server.js --port ${PORT + 1}\n`);
  process.exit(1);
}

server.on('error', (e) => {
  if (e && e.code === 'EADDRINUSE') {
    /* If API Router itself is already serving this port, just open the panel. */
    const probeHost = HOST === '0.0.0.0' || HOST === '::' ? '127.0.0.1' : HOST;
    let done = false;
    const finish = (isRouter) => {
      if (done) return;
      done = true;
      if (!isRouter) return portInUse();
      const url = `http://localhost:${PORT}/admin`;
      console.log(`\n  API Router is already running — panel: ${url}\n`);
      if (ARGS.open) openBrowser(url);
      process.exit(0);
    };
    try {
      const req = http.get({ host: probeHost, port: PORT, path: '/healthz', timeout: 1500 }, (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (c) => { body += c; });
        res.on('end', () => {
          let j = null;
          try { j = JSON.parse(body); } catch { }
          finish(!!(j && j.ok && j.app === 'API Router'));
        });
      });
      req.on('timeout', () => { req.destroy(); finish(false); });
      req.on('error', () => finish(false));
    } catch { finish(false); }
    return;
  }
  console.error('server error:', e && e.message);
  process.exit(1);
});

server.listen(PORT, HOST, async () => {
  const lan = HOST === '0.0.0.0' || HOST === '::' ? lanAddresses() : [];
  console.log([
    '',
    '  █████╗ ██████╗ ██╗    ██████╗  ██████╗ ██╗   ██╗████████╗███████╗██████╗ ',
    '  ██╔══██╗██╔══██╗██║    ██╔══██╗██╔═══██╗██║   ██║╚══██╔══╝██╔════╝██╔══██╗',
    '  ███████║██████╔╝██║    ██████╔╝██║   ██║██║   ██║   ██║   █████╗  ██████╔╝',
    '  ██╔══██║██╔═══╝ ██║    ██╔══██╗██║   ██║██║   ██║   ██║   ██╔══╝  ██╔══██╗',
    '  ██║  ██║██║     ██║    ██║  ██║╚██████╔╝╚██████╔╝   ██║   ███████╗██║  ██║',
    '  ╚═╝  ╚═╝╚═╝     ╚═╝    ╚═╝  ╚═╝ ╚═════╝  ╚═════╝    ╚═╝   ╚══════╝╚═╝  ╚═╝',
    `   API Router v${PKG.version} — running (Node.js ${process.version}, ${process.platform}/${process.arch})`,
    '  ─────────────────────────────────────────────────────────────',
    `  Local:    http://localhost:${PORT}/admin`,
    ...lan.map(ip => `  Network:  http://${ip}:${PORT}/admin`),
    `  API:      http://localhost:${PORT}/v1/chat/completions`,
    `  Data:     ${DB_FILE}`,
    `  Password: ${ENV.ADMIN_PASSWORD ? 'env ADMIN_PASSWORD' : 'set in the panel on first visit'}`,
    `  Proxy:    ${proxyFetch ? proxyFetch.proxyInfo.url + ' (upstream calls)' : 'direct (no HTTPS_PROXY set)'}`,
    `  Relay:    ${ENV.RELAY_TOKEN ? 'enabled on this node (/api/relay)' : 'client mode (configure in panel → Settings)'}`,
    `  Update:   ${updater ? (String(process.env.UPDATE_CHECK || '') === '0' ? 'disabled (--no-update)' : 'auto from GitHub (' + (process.env.UPDATE_REPO || 'Mohammad-amin-sabouhi/API-Router') + ')') : 'unavailable'}`,
    '  ─────────────────────────────────────────────────────────────',
    '  Press Ctrl+C to stop',
    '',
  ].join('\n'));

  if (ARGS.open) openBrowser(`http://localhost:${PORT}/admin`);

  if (updater) {
    try { updater.autoStart(); } catch (e) { console.log('  Update:   check failed — ' + (e && e.message)); }
  }

  if (tunnel) {
    try {
      await tunnel.autoStart();
      const st = tunnel.status();
      if (st.running) {
        console.log(`  Tunnel:   ${st.mode} mode — ${st.url || 'starting… (see panel → Settings → Tunnel)'}`);
      } else if (st.lastError) {
        console.log(`  Tunnel:   not started — ${st.lastError}`);
      }
    } catch (e) { console.log('  Tunnel:   failed — ' + (e && e.message)); }
  }
});
