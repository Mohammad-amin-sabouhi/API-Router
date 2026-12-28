/* =====================================================================
   Proxy-aware fetch for the Node self-host edition (zero dependencies)
   ---------------------------------------------------------------------
   Reads HTTPS_PROXY / HTTP_PROXY / ALL_PROXY / ROUTER_PROXY (+ NO_PROXY)
   and routes upstream requests through:
     - http://  or https://  proxy  (HTTP CONNECT tunnel)
     - socks5:// / socks5h:// / socks://  proxy  (SOCKS5, no auth)
   When no proxy is configured it returns null and the engine keeps using
   the built-in fetch (keep-alive, HTTP/2 where available).
   ===================================================================== */
'use strict';
const http = require('http');
const https = require('https');
const net = require('net');
const tls = require('tls');
const { Readable } = require('stream');

function pickProxyEnv(env) {
  const keys = ['ROUTER_PROXY', 'HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy'];
  for (const k of keys) {
    const v = env[k];
    if (v && String(v).trim()) return String(v).trim();
  }
  return '';
}
function parseProxy(raw) {
  let s = String(raw || '').trim();
  if (!s) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'http://' + s;
  try {
    const u = new URL(s);
    const protocol = u.protocol.toLowerCase();
    if (!['http:', 'https:', 'socks5:', 'socks5h:', 'socks:'].includes(protocol)) return null;
    return {
      protocol,
      host: u.hostname,
      port: parseInt(u.port || (protocol === 'https:' ? '443' : protocol.startsWith('socks') ? '1080' : '80'), 10),
      username: decodeURIComponent(u.username || ''),
      password: decodeURIComponent(u.password || ''),
    };
  } catch { return null; }
}
function noProxyMatch(host, env) {
  const raw = env.NO_PROXY || env.no_proxy || '';
  if (!raw) return false;
  const h = String(host || '').toLowerCase();
  for (const part of raw.split(',').map(x => x.trim().toLowerCase()).filter(Boolean)) {
    if (part === '*') return true;
    const p = part.replace(/^\./, '');
    if (h === p || h.endsWith('.' + p)) return true;
  }
  return false;
}
function proxyAuthHeader(proxy) {
  if (!proxy.username && !proxy.password) return null;
  return 'Basic ' + Buffer.from(proxy.username + ':' + proxy.password).toString('base64');
}

/* ---------- HTTP CONNECT tunnel ---------- */
function connectHttpProxy(proxy, targetHost, targetPort, timeoutMs) {
  return new Promise((resolve, reject) => {
    const mod = proxy.protocol === 'https:' ? https : http;
    const headers = { Host: `${targetHost}:${targetPort}` };
    const auth = proxyAuthHeader(proxy);
    if (auth) headers['Proxy-Authorization'] = auth;
    const req = mod.request({
      host: proxy.host, port: proxy.port, method: 'CONNECT',
      path: `${targetHost}:${targetPort}`, headers, agent: false,
      rejectUnauthorized: process.env.NODE_TLS_REJECT_UNAUTHORIZED !== '0',
    });
    const timer = setTimeout(() => { try { req.destroy(); } catch { } reject(new Error('proxy connect timeout')); }, timeoutMs || 20000);
    req.on('connect', (res, socket) => {
      clearTimeout(timer);
      if (res.statusCode !== 200) {
        try { socket.destroy(); } catch { }
        reject(new Error(`proxy CONNECT failed: HTTP ${res.statusCode}`));
        return;
      }
      resolve(socket);
    });
    req.on('error', (e) => { clearTimeout(timer); reject(new Error('proxy error: ' + e.message)); });
    req.end();
  });
}

/* ---------- SOCKS5 tunnel (no auth) ---------- */
function connectSocks5(proxy, targetHost, targetPort, timeoutMs) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host: proxy.host, port: proxy.port });
    let settled = false;
    const done = (err, s) => { if (settled) return; settled = true; clearTimeout(timer); if (err) { try { sock.destroy(); } catch { } reject(err); } else resolve(s); };
    const timer = setTimeout(() => done(new Error('socks5 connect timeout')), timeoutMs || 20000);
    sock.on('error', (e) => done(new Error('socks5 error: ' + e.message)));
    sock.on('connect', () => {
      /* greeting: version 5, 1 method, no auth */
      sock.write(Buffer.from([0x05, 0x01, 0x00]));
    });
    let stage = 'greeting';
    let buf = Buffer.alloc(0);
    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (stage === 'greeting') {
        if (buf.length < 2) return;
        if (buf[0] !== 0x05 || buf[1] !== 0x00) return done(new Error('socks5: no acceptable auth method'));
        buf = buf.subarray(2);
        stage = 'connect';
        const hostBuf = Buffer.from(String(targetHost), 'utf8');
        const portBuf = Buffer.alloc(2);
        portBuf.writeUInt16BE(targetPort, 0);
        const req = Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]), hostBuf, portBuf]);
        sock.write(req);
      }
      if (stage === 'connect') {
        if (buf.length < 4) return;
        if (buf[0] !== 0x05) return done(new Error('socks5: bad reply version'));
        if (buf[1] !== 0x00) return done(new Error('socks5: connect failed (code ' + buf[1] + ')'));
        const atyp = buf[3];
        let need = 0;
        if (atyp === 0x01) need = 4 + 4 + 2;
        else if (atyp === 0x03) { if (buf.length < 5) return; need = 4 + 1 + buf[4] + 2; }
        else if (atyp === 0x04) need = 4 + 16 + 2;
        else return done(new Error('socks5: bad address type'));
        if (buf.length < need) return;
        sock.removeAllListeners('data');
        done(null, sock);
      }
    });
  });
}

async function openTunnel(proxy, targetHost, targetPort) {
  let socket;
  if (proxy.protocol.startsWith('socks')) socket = await connectSocks5(proxy, targetHost, targetPort, 20000);
  else socket = await connectHttpProxy(proxy, targetHost, targetPort, 20000);
  return socket;
}

function tlsWrap(socket, host) {
  return new Promise((resolve, reject) => {
    const t = tls.connect({
      socket, servername: net.isIP(host) ? undefined : host,
      rejectUnauthorized: process.env.NODE_TLS_REJECT_UNAUTHORIZED !== '0',
    });
    const timer = setTimeout(() => { try { t.destroy(); } catch { } reject(new Error('tls handshake timeout')); }, 20000);
    t.once('secureConnect', () => { clearTimeout(timer); resolve(t); });
    t.once('error', (e) => { clearTimeout(timer); reject(e); });
  });
}

function bodyToBuffer(body) {
  if (body === undefined || body === null) return null;
  if (typeof body === 'string') return Buffer.from(body, 'utf8');
  if (Buffer.isBuffer(body)) return body;
  if (body instanceof Uint8Array) return Buffer.from(body);
  if (body instanceof ArrayBuffer) return Buffer.from(new Uint8Array(body));
  return Buffer.from(String(body), 'utf8');
}

async function proxiedRequest(proxy, targetUrl, init, redirects) {
  const u = new URL(targetUrl);
  const isHttps = u.protocol === 'https:';
  const targetPort = parseInt(u.port || (isHttps ? '443' : '80'), 10);
  const method = String((init && init.method) || 'GET').toUpperCase();
  const headers = {};
  if (init && init.headers) {
    if (typeof init.headers.forEach === 'function' && !Array.isArray(init.headers)) init.headers.forEach((v, k) => { headers[k] = v; });
    else for (const [k, v] of Object.entries(init.headers)) headers[k] = v;
  }
  if (!Object.keys(headers).some(k => k.toLowerCase() === 'host')) headers.Host = u.host;
  const bodyBuf = bodyToBuffer(init && init.body);
  if (bodyBuf && !Object.keys(headers).some(k => k.toLowerCase() === 'content-length')) headers['Content-Length'] = String(bodyBuf.length);

  let socket = await openTunnel(proxy, u.hostname, targetPort);
  if (isHttps) socket = await tlsWrap(socket, u.hostname);

  const result = await new Promise((resolve, reject) => {
    const signal = init && init.signal;
    let aborted = false;
    const onAbort = () => {
      aborted = true;
      try { req.destroy(new Error('aborted')); } catch { }
      try { socket.destroy(); } catch { }
    };
    if (signal) {
      if (signal.aborted) { try { socket.destroy(); } catch { } return reject(Object.assign(new Error('The operation was aborted'), { name: 'AbortError' })); }
      signal.addEventListener('abort', onAbort, { once: true });
    }
    const agent = new http.Agent({ keepAlive: false });
    agent.createConnection = () => socket;
    const req = http.request({
      host: u.hostname, port: targetPort, path: u.pathname + u.search, method, headers, agent,
    }, (res) => {
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve({ res, socket });
    });
    req.on('error', (e) => {
      if (signal) signal.removeEventListener('abort', onAbort);
      if (aborted) reject(Object.assign(new Error('The operation was aborted'), { name: 'AbortError' }));
      else reject(e);
    });
    if (bodyBuf && method !== 'GET' && method !== 'HEAD') req.write(bodyBuf);
    req.end();
  });

  const { res } = result;
  const status = res.statusCode || 502;
  const location = res.headers.location;
  if ([301, 302, 303, 307, 308].includes(status) && location && (redirects || 0) < 3) {
    res.resume();
    const nextUrl = new URL(location, targetUrl).toString();
    const nextInit = { ...(init || {}), method: (status === 303 || ((status === 301 || status === 302) && method === 'POST')) ? 'GET' : method };
    if (nextInit.method === 'GET') delete nextInit.body;
    return proxiedRequest(proxy, nextUrl, nextInit, (redirects || 0) + 1);
  }
  const outHeaders = new Headers();
  for (const [k, v] of Object.entries(res.headers)) {
    if (v == null) continue;
    if (['connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'proxy-authenticate'].includes(k.toLowerCase())) continue;
    if (Array.isArray(v)) v.forEach(x => outHeaders.append(k, x));
    else outHeaders.set(k, String(v));
  }
  const noBody = method === 'HEAD' || status === 204 || status === 304;
  const stream = noBody ? null : Readable.toWeb(res);
  return new Response(stream, { status, statusText: res.statusMessage || '', headers: outHeaders });
}

function createProxyFetch(env) {
  env = env || process.env;
  const raw = pickProxyEnv(env);
  if (!raw) return null;
  const proxy = parseProxy(raw);
  if (!proxy) return null;
  const masked = `${proxy.protocol}//${proxy.host}:${proxy.port}`;
  const fetchFn = async (input, init) => {
    const url = typeof input === 'string' ? input : (input && input.url) || String(input);
    let host = '';
    try { host = new URL(url).hostname; } catch { return fetch(input, init); }
    if (noProxyMatch(host, env)) return fetch(input, init);
    return proxiedRequest(proxy, url, init, 0);
  };
  fetchFn.proxyInfo = { protocol: proxy.protocol.replace(':', ''), host: proxy.host, port: proxy.port, url: masked };
  return fetchFn;
}

module.exports = { createProxyFetch, parseProxy, pickProxyEnv };
