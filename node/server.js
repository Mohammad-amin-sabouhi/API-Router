#!/usr/bin/env node
/* =====================================================================
   API Router v2 — Node.js server (self-host: your server or your PC)
   ---------------------------------------------------------------------
   Runs the exact same engine as the Cloudflare Worker build — the same
   public site, admin panel, smart routing, playground and API.

   Run:    node server.js
   Env:    PORT=8787  HOST=0.0.0.0  DATA_DIR=./data  ADMIN_PASSWORD=…
   Needs:  Node.js >= 18  (zero npm dependencies)
   ===================================================================== */
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const { Readable } = require('stream');

const worker = require('./core.js');

const PORT = parseInt(process.env.PORT || '8787', 10) || 8787;
const HOST = process.env.HOST || '0.0.0.0';
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'router.db');
const MAX_BODY = 100 * 1024 * 1024; /* 100MB cap (audio/images uploads) */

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
   env for the worker: DB binding + optional ADMIN_PASSWORD
   (no Cloudflare AI binding locally — Workers AI is a Cloudflare feature)
   ===================================================================== */
fs.mkdirSync(DATA_DIR, { recursive: true });
const ENV = { DB: new FileD1(DB_FILE) };
if (process.env.ADMIN_PASSWORD) ENV.ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;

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
    out.on('close', resolve);
    nodeStream.on('error', () => { try { out.end(); } catch { } resolve(); });
  });
}

/* =====================================================================
   HTTP server
   ===================================================================== */
const server = http.createServer(async (req, out) => {
  try {
    const webReq = await nodeToWebRequest(req);
    const res = await worker.fetch(webReq, ENV, ctx());
    await webResponseToNode(res, out);
  } catch (e) {
    if (!out.headersSent) out.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
    out.end(JSON.stringify({ error: { message: 'gateway error: ' + String((e && e.message) || e), type: 'gateway_error' } }));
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
  try { await Promise.allSettled([...pending]); } catch { }
  try { ENV.DB.db.close(); } catch { }
  process.exit(0);
}
process.on('SIGINT', () => { console.log('\nshutting down…'); shutdown(); });
process.on('SIGTERM', () => shutdown());

server.listen(PORT, HOST, () => {
  console.log([
    '',
    '  ██╗  ██╗ █████╗ ██████╗ ██╗     ███████╗██████╗  ██████╗',
    '  ██║  ██║██╔══██╗██╔══██╗██║     ██╔════╝╚════██╗██╔════╝',
    '  ███████║███████║██████╔╝██║     █████╗   █████╔╝╚█████╗ ',
    '  ██╔══██║██╔══██║██╔══██╗██║     ██╔══╝   ██╔══╝  ╚═══██╗',
    '  ██║  ██║██║  ██║██████╔╝███████╗███████╗███████╗██████╔╝',
    '  ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ ╚══════╝╚══════╝╚══════╝╚═════╝ ',
    `   API Router v${worker.fetch ? '2.0.0' : '2'} — running (Node.js ${process.version})`,
    '  ─────────────────────────────────────────────────',
    `  Local:    http://localhost:${PORT}/`,
    `  Admin:    http://localhost:${PORT}/#Admin`,
    `  API:      http://localhost:${PORT}/v1/chat/completions`,
    `  Data:     ${DB_FILE}`,
    `  Password: ${ENV.ADMIN_PASSWORD ? 'env ADMIN_PASSWORD' : 'set in the panel on first visit'}`,
    '  ─────────────────────────────────────────────────',
    '  Press Ctrl+C to stop',
    '',
  ].join('\n'));
});
