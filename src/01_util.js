/* ============ utilities ============ */
const enc = new TextEncoder();
const dec = new TextDecoder();

function uid() {
  return crypto.randomUUID().replace(/-/g, '').slice(0, 16);
}
function nowISO() { return new Date().toISOString(); }
function nowMs() { return Date.now(); }
function dayStr(d) { const x = d ? new Date(d) : new Date(); return x.toISOString().slice(0, 10); }

function randomHex(nBytes) {
  const b = crypto.getRandomValues(new Uint8Array(nBytes));
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(str));
  const u = new Uint8Array(buf);
  let s = '';
  for (const x of u) s += x.toString(16).padStart(2, '0');
  return s;
}

/* PBKDF2 password hashing (hex salt, hex hash) */
async function hashPassword(pass, saltHex) {
  const salt = saltHex ? hexToBytes(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 120000, hash: 'SHA-256' }, base, 256);
  return { salt: bytesToHex(salt), hash: bytesToHex(new Uint8Array(bits)) };
}
function hexToBytes(hex) {
  const u = new Uint8Array(hex.length / 2);
  for (let i = 0; i < u.length; i++) u[i] = parseInt(hex.substr(i * 2, 2), 16);
  return u;
}
function bytesToHex(u) {
  let s = '';
  for (const x of u) s += x.toString(16).padStart(2, '0');
  return s;
}
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

/* HMAC-SHA256 (hex) */
async function hmacHex(secretHex, message) {
  const key = await crypto.subtle.importKey('raw', hexToBytes(secretHex), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return bytesToHex(new Uint8Array(sig));
}

/* base64 */
function b64FromBytes(u) {
  let s = '';
  const CH = 0x8000;
  for (let i = 0; i < u.length; i += CH) s += String.fromCharCode.apply(null, u.subarray(i, i + CH));
  return btoa(s);
}
function bytesFromB64(str) {
  const s = atob(str);
  const u = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i);
  return u;
}

/* ---- responses ---- */
function jsonResp(status, obj, headers) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...(headers || {}) },
  });
}
/* OpenAI-style error object (with CORS — used on public endpoints) */
function apiError(status, message, code) {
  return jsonResp(status, {
    error: { message, type: code || 'gateway_error', code: code || 'gateway_error' },
  }, CORS_HEADERS);
}

/* ---- CORS ---- */
const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type, x-api-key, x-goog-api-key, anthropic-version, anthropic-dangerous-direct-browser-access, X-Goog-Api-Key, X-API-Panel-Admin',
  'Access-Control-Expose-Headers': 'X-Request-Id, X-API-Panel-Model, X-API-Panel-Provider, X-API-Panel-Swap, X-API-Panel-Swap-Reason',
  'Access-Control-Max-Age': '86400',
};
function withCors(headers) { return { ...(headers || {}), ...CORS_HEADERS }; }

function parseCookie(request, name) {
  const raw = request.headers.get('Cookie') || '';
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) return part.slice(idx + 1).trim();
  }
  return null;
}

function clientIp(request) {
  return (request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For') || '').split(',')[0].trim() || 'unknown';
}

function fmtCost(n) { return Math.round((n || 0) * 1e6) / 1e6; }
function fmtTokens(n) { return Number(n) || 0; }

/* in-memory isolate state */
const MEM = {
  schemaReady: false,
  providersCache: { at: 0, data: null },
  settingsCache: new Map(), // settings key -> { at, v }
  keyCache: new Map(),      // downstream key hash -> { at, k }
  statsCache: { at: 0, data: null },
  rr: new Map(),           // providerId -> round-robin index
  loginFails: new Map(),   // ip -> { n, until }
  errWindow: new Map(),    // providerId -> recent outcomes [{ok,ts}] (smart routing score)
  pgLimiter: new Map(),    // playground ip -> { n, resetAt }
  rpmWindow: new Map(),    // apiKeyId -> [ts,…] sliding minute (fast RPM limiter)
  keyRpmWindow: new Map(), // upstream keyId -> [ts,…] sliding minute (per-account RPM)
  relay: null,             // { url, token } when relay routing is enabled
  upstreamFetch: null,     // Node-injected proxy-aware fetch (HTTP/SOCKS5)
  combosCache: { at: 0, data: null },
  autoProvidersDone: false,
  lastCleanup: 0,
};

/* ---- sliding-minute RPM limiter (pure in-memory — zero latency) ----
   Replaces a per-request D1 COUNT on the hot path: the limiter is
   consulted in nanoseconds instead of a database round-trip, so keys
   with an RPM quota are served just as fast as keys without one. */
function rpmAllowed(apiKeyId, limit) {
  if (!limit || limit <= 0) return true;
  const now = nowMs();
  let arr = MEM.rpmWindow.get(apiKeyId);
  if (!arr) { arr = []; MEM.rpmWindow.set(apiKeyId, arr); }
  while (arr.length && now - arr[0] > 60 * 1000) arr.shift();
  if (arr.length >= limit) return false;
  arr.push(now);
  if (MEM.rpmWindow.size > 3000) { /* keep memory bounded */
    for (const [k, v] of MEM.rpmWindow) { if (!v.length || now - v[v.length - 1] > 60 * 1000) MEM.rpmWindow.delete(k); if (MEM.rpmWindow.size <= 2000) break; }
  }
  return true;
}

/* ---- tiny parallel pool (used by key/channel testing sweeps) ---- */
async function mapPool(items, limit, fn) {
  const out = new Array(items.length);
  let i = 0;
  const workers = new Array(Math.min(limit, items.length || 0)).fill(0).map(async () => {
    while (i < items.length) {
      const idx = i++;
      try { out[idx] = await fn(items[idx], idx); } catch (e) { out[idx] = { error: String((e && e.message) || e) }; }
    }
  });
  await Promise.all(workers);
  return out;
}

/* sliding error window used by the smart router: providers that
   recently errored are deprioritized (see providerScore in 06_proxy) */
function recordProviderOutcome(providerId, ok) {
  const now = nowMs();
  let arr = MEM.errWindow.get(providerId);
  if (!arr) { arr = []; MEM.errWindow.set(providerId, arr); }
  arr.push({ ok: !!ok, ts: now });
  while (arr.length && now - arr[0].ts > 5 * 60 * 1000) arr.shift();
  if (arr.length > 40) arr.splice(0, arr.length - 40);
}
function providerErrorRate(providerId) {
  const arr = MEM.errWindow.get(providerId);
  if (!arr || !arr.length) return 0;
  const bad = arr.reduce((a, x) => a + (x.ok ? 0 : 1), 0);
  return bad / arr.length;
}

function jsonSafeParse(str, fallback) {
  try { const v = JSON.parse(str); return v === null || v === undefined ? fallback : v; } catch { return fallback; }
}
function clampInt(v, min, max, dflt) {
  const n = parseInt(v, 10);
  if (isNaN(n)) return dflt;
  return Math.max(min, Math.min(max, n));
}
function clampFloat(v, min, max, dflt) {
  const n = parseFloat(v);
  if (isNaN(n)) return dflt;
  return Math.max(min, Math.min(max, n));
}
