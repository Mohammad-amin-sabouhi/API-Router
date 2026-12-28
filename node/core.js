/* ================================================================
   API Router — LLM API Gateway for Cloudflare Workers
   ----------------------------------------------------------------
   One-file deploy via Cloudflare dashboard (no terminal needed).
   Requires a single D1 database binding named `DB`.

   Features:
   - Public site (playground / docs / tools / models / status) at `/`
   - Admin panel at `/admin` (also reachable via `/#Admin`)
   - OpenAI-compatible unified API (/v1/*), Anthropic (/v1/messages),
     Gemini native (/v1beta/models/{m}:generateContent) + path prefixes
   - Multi-provider channels (OpenAI / Anthropic / Gemini / Groq /
     DeepSeek / OpenRouter / Mistral / xAI / Together / custom …)
   - Cloudflare Workers AI (binding `AI`) + keyless free models
     (Pollinations) — auto-provisioned on first run
   - Smart auto-switching to the best provider & key (latency +
     failure history scoring), weighted load balancing, failover,
     cooldowns, circuit breaker, auto health checks
   - Model intelligence (v2.1): every request is analyzed and instantly
     matched to a capable model — images in chat → vision model, audio
     parts → audio model, web-search tools → search model, embedding
     calls → embedding model — with in-memory capability detection
     and automatic model swapping (<1ms routing decision)
   - Full model taxonomy: chat / vision / reasoning / coding /
     web-search / speech-to-text / text-to-speech / voice chat /
     embeddings / rerank / image-gen / video / moderation
   - Fast-path architecture: in-memory RPM limiter, cached routing
     indexes, parallel health sweeps, raw passthrough bodies
   - Per-key health testing ("تست گیرنده") + test-all sweep
   - Import providers/keys from ApiPad exports (JSON v2/v1 + .env)
   - Public playground: chat with free models without any API key
   - Multi-key rotation, virtual API keys with quotas (USD / tokens /
     requests), expiry, model restrictions, RPM rate limits
   - Usage analytics, per-model pricing, request logs (D1)
   - Admin panel (letterpress UI, fa/en, dark/light)
   - Node.js self-host build (server/PC, same engine, no deps)
   ================================================================ */

const APP_NAME = 'API Router';
const APP_VERSION = '2.2.0';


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


/* ============ data layer (Cloudflare D1) ============ */

const SCHEMA_VERSION = 2;

const SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS providers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    preset TEXT NOT NULL DEFAULT 'custom',
    type TEXT NOT NULL DEFAULT 'openai',
    base_url TEXT NOT NULL,
    models TEXT NOT NULL DEFAULT '[]',
    model_mapping TEXT NOT NULL DEFAULT '{}',
    keys TEXT NOT NULL DEFAULT '[]',
    weight INTEGER NOT NULL DEFAULT 10,
    priority INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    notes TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'unknown',
    latency_ms INTEGER,
    tested_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS apikeys (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    key TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    allowed_models TEXT NOT NULL DEFAULT '[]',
    rpm_limit INTEGER NOT NULL DEFAULT 0,
    quota_usd REAL NOT NULL DEFAULT 0,
    used_usd REAL NOT NULL DEFAULT 0,
    quota_tokens INTEGER NOT NULL DEFAULT 0,
    used_tokens INTEGER NOT NULL DEFAULT 0,
    quota_requests INTEGER NOT NULL DEFAULT 0,
    used_requests INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_used_at TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    key_id TEXT NOT NULL DEFAULT '',
    key_name TEXT NOT NULL DEFAULT '',
    provider_id TEXT NOT NULL DEFAULT '',
    provider_name TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    channel_type TEXT NOT NULL DEFAULT '',
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cost REAL NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    status_code INTEGER NOT NULL DEFAULT 0,
    ok INTEGER NOT NULL DEFAULT 1,
    stream INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    smart_route TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    ua TEXT NOT NULL DEFAULT ''
  )`,
  `CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(ts)`,
  `CREATE INDEX IF NOT EXISTS idx_logs_key_ts ON logs(key_id, ts)`,
  `CREATE INDEX IF NOT EXISTS idx_logs_model ON logs(model)`,
  `CREATE TABLE IF NOT EXISTS usage_daily (
    day TEXT NOT NULL,
    key_id TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    provider_id TEXT NOT NULL DEFAULT '',
    requests INTEGER NOT NULL DEFAULT 0,
    errors INTEGER NOT NULL DEFAULT 0,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cost REAL NOT NULL DEFAULT 0,
    PRIMARY KEY (day, key_id, model, provider_id)
  )`,
];

async function initSchema(env) {
  if (MEM.schemaReady) return;
  const db = env.DB;
  for (const sql of SCHEMA_STATEMENTS) await db.prepare(sql).run();
  const cur = await getSetting(env, 'schema_version', 0);
  const curN = Number(cur);
  /* --- v2 migration: logs.smart_route (smart-routing swap notes) --- */
  if (curN < 2) {
    try { await db.prepare("SELECT smart_route FROM logs LIMIT 1").first(); }
    catch { try { await db.prepare("ALTER TABLE logs ADD COLUMN smart_route TEXT NOT NULL DEFAULT ''").run(); } catch { /* column exists */ } }
    await setSetting(env, 'schema_version', String(SCHEMA_VERSION));
  }
  MEM.schemaReady = true;
}

/* ---------- settings ----------
   Read on every request → kept in a short-lived isolate cache.
   Every write invalidates the cache, so admin changes apply instantly. */
const SETTINGS_CACHE_TTL_MS = 20000;
async function getSetting(env, k, dflt) {
  const now = nowMs();
  const c = MEM.settingsCache.get(k);
  if (c && now - c.at < SETTINGS_CACHE_TTL_MS) return c.v;
  const row = await env.DB.prepare('SELECT v FROM settings WHERE k = ?').bind(k).first();
  const v = row ? row.v : dflt;
  MEM.settingsCache.set(k, { at: now, v });
  return v;
}
async function setSetting(env, k, v) {
  await env.DB.prepare('INSERT INTO settings (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v').bind(k, String(v)).run();
  MEM.settingsCache.set(k, { at: nowMs(), v: String(v) });
}
function invalidateSettings() { MEM.settingsCache.clear(); }
async function getSettingJson(env, k, dflt) { return jsonSafeParse(await getSetting(env, k, null), dflt); }
async function setSettingJson(env, k, obj) { await setSetting(env, k, JSON.stringify(obj)); }

async function getSiteSettings(env) {
  const def = {
    name: 'API Router',
    tagline: 'دروازه یکپارچه API مدل‌های زبانی',
    logRetentionDays: 7,
    maxAttempts: 3,
    upstreamTimeoutMs: 120000,
    sessionHours: 24,
    /* v2 — smart routing / resilience */
    routingMode: 'smart',      // 'smart' | 'weighted' (priority groups)
    cooldownMinutes: 1,       // cool a failing key for N minutes
    failThreshold: 3,          // fails before a key is marked invalid
    autoTestHours: 6,          // auto health-check sweep interval (0 = off)
    /* v2.1 — model intelligence: analyze every request and, when the
       requested model can't serve it (image in a chat, web-search tool,
       audio part, embedding call …), instantly switch to a model that
       can — before the request leaves the router. */
    smartRouting: true,
    smartRouteStrict: false,   // true: return 400 when no capable model exists
                               // false: best-effort forward to the original model
    /* v2 — public site */
    playgroundEnabled: true,   // free playground on the public site
    playgroundRpm: 6,          // max playground requests/minute per IP
    publicStatus: true,        // show live provider status board on the site
  };
  const s = await getSettingJson(env, 'site_settings', null);
  const merged = { ...def, ...(s || {}) };
  /* migrate the old default brands (v1.x) to the new one, keeping custom names */
  if (['FreeAPIkey', 'GatePad', 'API panel'].includes(merged.name)) {
    merged.name = def.name;
    merged.tagline = def.tagline;
    if (!MEM.siteNameMigrated) {
      MEM.siteNameMigrated = true;
      try { await setSettingJson(env, 'site_settings', merged); } catch { /* best effort */ }
    }
  }
  if (!['smart', 'weighted'].includes(merged.routingMode)) merged.routingMode = 'smart';
  return merged;
}
async function saveSiteSettings(env, patch) {
  const cur = await getSiteSettings(env);
  const next = { ...cur };
  for (const k of ['name', 'tagline']) if (patch[k] !== undefined) next[k] = String(patch[k]).slice(0, 120);
  for (const k of ['logRetentionDays', 'maxAttempts', 'upstreamTimeoutMs', 'sessionHours',
                   'cooldownMinutes', 'failThreshold', 'autoTestHours', 'playgroundRpm']) {
    if (patch[k] !== undefined) next[k] = clampInt(patch[k], k === 'logRetentionDays' ? 1 : 1, 3650, cur[k]);
  }
  if (patch.routingMode !== undefined) next.routingMode = patch.routingMode === 'weighted' ? 'weighted' : 'smart';
  if (patch.smartRouting !== undefined) next.smartRouting = !!patch.smartRouting;
  if (patch.smartRouteStrict !== undefined) next.smartRouteStrict = !!patch.smartRouteStrict;
  for (const k of ['playgroundEnabled', 'publicStatus']) {
    if (patch[k] !== undefined) next[k] = !!patch[k];
  }
  await setSettingJson(env, 'site_settings', next);
  return next;
}

/* ---------- providers ---------- */
function providerFromRow(row) {
  return {
    id: row.id, name: row.name, preset: row.preset, type: row.type, baseUrl: row.base_url,
    models: jsonSafeParse(row.models, []), modelMapping: jsonSafeParse(row.model_mapping, {}),
    keys: (jsonSafeParse(row.keys, []) || []).map(k => ({
      id: k.id || uid(), label: k.label || '', value: k.value || '',
      enabled: k.enabled !== false, status: k.status || 'unknown',
      failCount: k.failCount || 0, coolUntil: k.coolUntil || 0, lastLatency: k.lastLatency || null,
    })),
    weight: row.weight, priority: row.priority, enabled: !!row.enabled, notes: row.notes || '',
    status: row.status, latencyMs: row.latency_ms, testedAt: row.tested_at,
    createdAt: row.created_at, updatedAt: row.updated_at,
  };
}
function providerToRow(p) {
  return [
    p.id, p.name, p.preset || 'custom', p.type || 'openai', p.baseUrl,
    JSON.stringify(p.models || []), JSON.stringify(p.modelMapping || {}),
    JSON.stringify((p.keys || []).map(k => ({
      id: k.id || uid(), label: k.label || '', value: k.value || '',
      enabled: k.enabled !== false, status: k.status || 'unknown',
      failCount: k.failCount || 0, coolUntil: k.coolUntil || 0, lastLatency: k.lastLatency || null,
    }))),
    clampInt(p.weight, 1, 100, 10), clampInt(p.priority, 0, 100, 0), p.enabled ? 1 : 0,
    String(p.notes || ''), p.status || 'unknown', p.latencyMs == null ? null : clampInt(p.latencyMs, 0, 10 * 60 * 1000, null),
    p.testedAt || null, p.createdAt || nowISO(), p.updatedAt || nowISO(),
  ];
}
const PROVIDER_COLS = 'id, name, preset, type, base_url, models, model_mapping, keys, weight, priority, enabled, notes, status, latency_ms, tested_at, created_at, updated_at';

async function listProviders(env) {
  const now = nowMs();
  if (MEM.providersCache.data && now - MEM.providersCache.at < 10000) return MEM.providersCache.data;
  const { results } = await env.DB.prepare(`SELECT ${PROVIDER_COLS} FROM providers ORDER BY priority DESC, created_at ASC`).all();
  const list = (results || []).map(providerFromRow);
  MEM.providersCache = { at: now, data: list };
  return list;
}
function invalidateProviders() { MEM.providersCache = { at: 0, data: null }; }

async function getProvider(env, id) {
  const row = await env.DB.prepare(`SELECT ${PROVIDER_COLS} FROM providers WHERE id = ?`).bind(id).first();
  return row ? providerFromRow(row) : null;
}
async function upsertProvider(env, p) {
  const vals = providerToRow(p);
  await env.DB.prepare(`INSERT INTO providers (id, name, preset, type, base_url, models, model_mapping, keys, weight, priority, enabled, notes, status, latency_ms, tested_at, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET name=excluded.name, preset=excluded.preset, type=excluded.type, base_url=excluded.base_url,
      models=excluded.models, model_mapping=excluded.model_mapping, keys=excluded.keys, weight=excluded.weight,
      priority=excluded.priority, enabled=excluded.enabled, notes=excluded.notes, status=excluded.status,
      latency_ms=excluded.latency_ms, tested_at=excluded.tested_at, updated_at=excluded.updated_at`).bind(...vals).run();
  invalidateProviders();
  invalidatePublicStats(); /* model catalog on the public site stays fresh */
}
async function deleteProvider(env, id) {
  await env.DB.prepare('DELETE FROM providers WHERE id = ?').bind(id).run();
  invalidateProviders();
  invalidatePublicStats();
}

/* ---------- api keys ---------- */
const APIKEY_COLS = 'id, name, key, key_hash, enabled, allowed_models, rpm_limit, quota_usd, used_usd, quota_tokens, used_tokens, quota_requests, used_requests, expires_at, note, created_at, updated_at, last_used_at';
function apiKeyFromRow(row) {
  return {
    id: row.id, name: row.name, key: row.key, keyHash: row.key_hash, enabled: !!row.enabled,
    allowedModels: jsonSafeParse(row.allowed_models, []),
    rpmLimit: row.rpm_limit,
    quotaUsd: row.quota_usd, usedUsd: row.used_usd,
    quotaTokens: row.quota_tokens, usedTokens: row.used_tokens,
    quotaRequests: row.quota_requests, usedRequests: row.used_requests,
    expiresAt: row.expires_at || null, note: row.note || '',
    createdAt: row.created_at, updatedAt: row.updated_at, lastUsedAt: row.last_used_at || null,
  };
}
async function listApiKeys(env) {
  const { results } = await env.DB.prepare(`SELECT ${APIKEY_COLS} FROM apikeys ORDER BY created_at DESC`).all();
  return (results || []).map(apiKeyFromRow);
}
async function getApiKeyById(env, id) {
  const row = await env.DB.prepare(`SELECT ${APIKEY_COLS} FROM apikeys WHERE id = ?`).bind(id).first();
  return row ? apiKeyFromRow(row) : null;
}
async function getApiKeyByHash(env, hash) {
  /* hot path: authenticate every API request — cache briefly.
     Writes (create/update/delete/reset) invalidate immediately and
     usage bumps are mirrored into cached rows, so quotas stay enforced. */
  const c = MEM.keyCache.get(hash);
  if (c && nowMs() - c.at < 10000) return c.k;
  const row = await env.DB.prepare(`SELECT ${APIKEY_COLS} FROM apikeys WHERE key_hash = ?`).bind(hash).first();
  const k = row ? apiKeyFromRow(row) : null;
  if (MEM.keyCache.size > 500) MEM.keyCache.clear();
  MEM.keyCache.set(hash, { at: nowMs(), k });
  return k;
}
function invalidateKeys() { MEM.keyCache.clear(); }
async function upsertApiKey(env, k) {
  await env.DB.prepare(`INSERT INTO apikeys (id, name, key, key_hash, enabled, allowed_models, rpm_limit, quota_usd, used_usd, quota_tokens, used_tokens, quota_requests, used_requests, expires_at, note, created_at, updated_at, last_used_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET name=excluded.name, key=excluded.key, key_hash=excluded.key_hash, enabled=excluded.enabled,
      allowed_models=excluded.allowed_models, rpm_limit=excluded.rpm_limit, quota_usd=excluded.quota_usd,
      quota_tokens=excluded.quota_tokens, quota_requests=excluded.quota_requests, expires_at=excluded.expires_at,
      note=excluded.note, updated_at=excluded.updated_at`).bind(
    k.id, k.name, k.key, k.keyHash, k.enabled ? 1 : 0, JSON.stringify(k.allowedModels || []), k.rpmLimit || 0,
    k.quotaUsd || 0, k.usedUsd || 0, k.quotaTokens || 0, k.usedTokens || 0, k.quotaRequests || 0, k.usedRequests || 0,
    k.expiresAt || null, k.note || '', k.createdAt || nowISO(), k.updatedAt || nowISO(), k.lastUsedAt || null
  ).run();
  invalidateKeys();
}
async function deleteApiKey(env, id) {
  await env.DB.prepare('DELETE FROM apikeys WHERE id = ?').bind(id).run();
  invalidateKeys();
}

/* ---------- usage accounting ---------- */
async function writeLogEntry(env, entry) {
  await env.DB.prepare(`INSERT INTO logs (ts, key_id, key_name, provider_id, provider_name, model, channel_type, input_tokens, output_tokens, cost, latency_ms, status_code, ok, stream, error, smart_route, ip, ua)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).bind(
    entry.ts || nowISO(), entry.keyId || '', entry.keyName || '', entry.providerId || '', entry.providerName || '',
    entry.model || '', entry.channelType || '', fmtTokens(entry.inputTokens), fmtTokens(entry.outputTokens),
    fmtCost(entry.cost), clampInt(entry.latencyMs, 0, 10 * 60 * 1000, 0), clampInt(entry.statusCode, 0, 599, 0),
    entry.ok ? 1 : 0, entry.stream ? 1 : 0, String(entry.error || '').slice(0, 500),
    String(entry.smartRoute || '').slice(0, 300), entry.ip || '', String(entry.ua || '').slice(0, 250)
  ).run();
}
async function bumpDailyUsage(env, e) {
  await env.DB.prepare(`INSERT INTO usage_daily (day, key_id, model, provider_id, requests, errors, input_tokens, output_tokens, cost)
    VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)
    ON CONFLICT(day, key_id, model, provider_id) DO UPDATE SET
      requests = requests + 1, errors = errors + excluded.errors,
      input_tokens = input_tokens + excluded.input_tokens, output_tokens = output_tokens + excluded.output_tokens,
      cost = cost + excluded.cost`).bind(
    dayStr(), e.keyId || '', e.model || '', e.providerId || '',
    e.ok ? 0 : 1, fmtTokens(e.inputTokens), fmtTokens(e.outputTokens), fmtCost(e.cost)
  ).run();
}
async function bumpKeyUsage(env, keyId, cost, inTok, outTok) {
  await env.DB.prepare('UPDATE apikeys SET used_usd = used_usd + ?, used_tokens = used_tokens + ?, used_requests = used_requests + 1, last_used_at = ? WHERE id = ?')
    .bind(fmtCost(cost), fmtTokens(inTok + outTok), nowISO(), keyId).run();
  /* keep cached rows in sync so quota checks in this isolate stay exact */
  for (const c of MEM.keyCache.values()) {
    if (c.k && c.k.id === keyId) {
      c.k.usedUsd = (c.k.usedUsd || 0) + fmtCost(cost);
      c.k.usedTokens = (c.k.usedTokens || 0) + fmtTokens(inTok + outTok);
      c.k.usedRequests = (c.k.usedRequests || 0) + 1;
    }
  }
}

async function purgeOldLogs(env) {
  const days = (await getSiteSettings(env)).logRetentionDays;
  const cutoff = new Date(nowMs() - days * 86400000).toISOString();
  await env.DB.prepare('DELETE FROM logs WHERE ts < ?').bind(cutoff).run();
}

/* last-minute request count for a key (RPM check) */
async function countRecentRequests(env, keyId, windowSec) {
  const cutoff = new Date(nowMs() - windowSec * 1000).toISOString();
  const row = await env.DB.prepare('SELECT COUNT(*) AS n FROM logs WHERE key_id = ? AND ts > ?').bind(keyId, cutoff).first();
  return row ? row.n : 0;
}

/* ================================================================
   v2 — Cloudflare Workers AI + keyless free providers (auto-setup)
   ================================================================ */

/* Popular Workers AI models (served through the `AI` binding — no key
   needed). Kept as an editable seed; the admin can refetch/edit the
   list per provider like any other channel. */
const WORKERS_AI_MODELS = [
  '@cf/meta/llama-3.3-70b-instruct-fp8-fast',
  '@cf/meta/llama-3.1-8b-instruct-fast',
  '@cf/meta/llama-3.1-8b-instruct',
  '@cf/meta/llama-3.2-3b-instruct',
  '@cf/meta/llama-3.2-1b-instruct',
  '@cf/mistralai/mistral-7b-instruct-v0.1',
  '@cf/meta/mistral-7b-instruct-v0.2',
  '@cf/google/gemma-7b-it',
  '@cf/google/gemma-2b-it',
  '@cf/qwen/qwen1.5-14b-chat-awq',
  '@cf/qwen/qwen1.5-7b-chat-awq',
  '@cf/qwen/qwen1.5-0.5b-chat',
  '@cf/deepseek-ai/deepseek-math-7b-instruct',
  '@cf/thebloke/openhermes-2.5-mistral-7b',
  '@cf/openchat/openchat-3.5-0106',
  '@cf/microsoft/phi-2',
  '@cf/baai/bge-m3',                /* embeddings */
  '@cf/baai/bge-small-en-v1.5',     /* embeddings */
  '@cf/openai/whisper',             /* speech-to-text */
];

/* keyless free OpenAI-compatible upstreams (no API key needed).
   Pollinations anonymous tier: chat via /openai, models via
   text.pollinations.ai/models. Verified free models: openai, openai-fast. */
const FREE_PROVIDER_PRESET = {
  pollinations: {
    name: 'Pollinations (رایگان، بدون کلید)',
    baseUrl: 'https://text.pollinations.ai/openai',
    type: 'openai',
    models: ['openai', 'openai-fast'],
    keyLabel: 'free-anonymous',
    notes: 'مدل‌های رایگان بدون نیاز به کلید — لایه ناشناس Pollinations (محدودیت نرخ دارد). برای پارک بازی عمومی استفاده می‌شود.',
  },
};

function isFreeProvider(p) {
  return !!(p && (p.type === 'workers' || p.preset === 'pollinations'));
}

/* server-side URL → (preset, type, name) hints — used by the ApiPad
   importer and any URL-based auto-detection (panel-side PRESETS
   mirror this list for the UI) */
const PRESET_HINTS = [
  { re: /api\.openai\.com/i, preset: 'openai', type: 'openai', name: 'OpenAI' },
  { re: /api\.anthropic\.com/i, preset: 'anthropic', type: 'anthropic', name: 'Anthropic' },
  { re: /generativelanguage\.googleapis\.com/i, preset: 'gemini', type: 'gemini', name: 'Google Gemini' },
  { re: /openrouter\.ai/i, preset: 'openrouter', type: 'openai', name: 'OpenRouter' },
  { re: /api\.groq\.com/i, preset: 'groq', type: 'openai', name: 'Groq' },
  { re: /api\.deepseek\.com/i, preset: 'deepseek', type: 'openai', name: 'DeepSeek' },
  { re: /api\.mistral\.ai/i, preset: 'mistral', type: 'openai', name: 'Mistral' },
  { re: /api\.x\.ai/i, preset: 'xai', type: 'openai', name: 'xAI (Grok)' },
  { re: /api\.together\.xyz|api\.together\.ai/i, preset: 'together', type: 'openai', name: 'Together' },
  { re: /api\.perplexity\.ai/i, preset: 'perplexity', type: 'openai', name: 'Perplexity' },
  { re: /api\.cohere\.com/i, preset: 'cohere', type: 'openai', name: 'Cohere' },
  { re: /api\.cerebras\.ai/i, preset: 'cerebras', type: 'openai', name: 'Cerebras' },
  { re: /api\.fireworks\.ai/i, preset: 'fireworks', type: 'openai', name: 'Fireworks' },
  { re: /api\.hyperbolic\.xyz/i, preset: 'hyperbolic', type: 'openai', name: 'Hyperbolic' },
  { re: /api\.novita\.ai|novita\.ai/i, preset: 'novita', type: 'openai', name: 'Novita' },
  { re: /api\.deepinfra\.com/i, preset: 'deepinfra', type: 'openai', name: 'DeepInfra' },
  { re: /api\.sambanova\.ai/i, preset: 'sambanova', type: 'openai', name: 'SambaNova' },
  { re: /api\.nvidia\.com|integrate\.api\.nvidia\.com/i, preset: 'nvidia', type: 'openai', name: 'NVIDIA NIM' },
  { re: /api\.siliconflow\.cn/i, preset: 'siliconflow', type: 'openai', name: 'SiliconFlow' },
  { re: /dashscope\.aliyuncs\.com/i, preset: 'dashscope', type: 'openai', name: 'Alibaba DashScope' },
  { re: /api\.minimax\.io|api\.minimax\.chat/i, preset: 'minimax', type: 'openai', name: 'MiniMax' },
  { re: /api\.moonshot\.cn|api\.moonshot\.ai/i, preset: 'moonshot', type: 'openai', name: 'Moonshot (Kimi)' },
  { re: /open\.bigmodel\.cn|api\.z\.ai/i, preset: 'glm', type: 'openai', name: 'Z.ai GLM' },
  { re: /api\.lingyiwanwu\.com|lingyiwanwu/i, preset: 'yi', type: 'openai', name: 'Lingyi (01.AI)' },
  { re: /api\.llama-api\.com/i, preset: 'llamaapi', type: 'openai', name: 'Llama API' },
  { re: /inference\.api\.ai\.net|ai\.net/i, preset: 'ainet', type: 'openai', name: 'AI.NET' },
  { re: /api\.lepton\.run/i, preset: 'lepton', type: 'openai', name: 'Lepton AI' },
  { re: /api\.atlassian\.com|atlantis/i, preset: 'atlantis', type: 'openai', name: 'Atlantis' },
  { re: /api\.chutes\.ai|chutes\.ai/i, preset: 'chutes', type: 'openai', name: 'Chutes' },
  { re: /text\.pollinations\.ai/i, preset: 'pollinations', type: 'openai', name: 'Pollinations' },
  { re: /router\.abacus\.ai/i, preset: 'abacus', type: 'openai', name: 'Abacus AI' },
  { re: /api\.targon\.com|targon\.ai/i, preset: 'targon', type: 'openai', name: 'Targon' },
  { re: /api\.arliai\.com/i, preset: 'arliai', type: 'openai', name: 'ArliAI' },
  { re: /api\.mammuth\.ai/i, preset: 'mammuth', type: 'openai', name: 'Mammuth' },
  { re: /api\.deltav\.space|deltav\.ai/i, preset: 'deltav', type: 'openai', name: 'DeltaV' },
  { re: /api\.awaud\.com/i, preset: 'awaud', type: 'openai', name: 'Awaud' },
  { re: /api\.liquid\.ai|api\.liquidai\.run/i, preset: 'liquid', type: 'openai', name: 'Liquid AI' },
  { re: /api\.huggingface\.co|router\.huggingface\.co/i, preset: 'huggingface', type: 'openai', name: 'Hugging Face' },
  { re: /api\.ppio\.ai|api\.ppinfra\.com/i, preset: 'ppio', type: 'openai', name: 'PPIO' },
  { re: /api\.modelscope\.cn/i, preset: 'modelscope', type: 'openai', name: 'ModelScope' },
  { re: /ovh\.ai|endpoints\.ai\.ovh\.net/i, preset: 'ovh', type: 'openai', name: 'OVH AI Endpoints' },
  { re: /api\.infermatic\.ai/i, preset: 'infermatic', type: 'openai', name: 'Infermatic' },
  { re: /api\.baseten\.co/i, preset: 'baseten', type: 'openai', name: 'Baseten' },
  { re: /api\.recraft\.ai/i, preset: 'recraft', type: 'openai', name: 'Recraft' },
  { re: /localhost:11434|127\.0\.0\.1:11434/i, preset: 'ollama', type: 'openai', name: 'Ollama' },
  { re: /localhost:1234|127\.0\.0\.1:1234/i, preset: 'lmstudio', type: 'openai', name: 'LM Studio' },
];
function hintForUrl(baseUrl) {
  const u = String(baseUrl || '');
  for (const h of PRESET_HINTS) if (h.re.test(u)) return h;
  return null;
}

/* Auto-provision on first run:
   - always: keyless Pollinations provider (free models, powers the public playground)
   - when the `AI` binding exists: a Workers AI channel with the model seed above
   Admins can disable/delete either like any other provider. */
async function ensureAutoProviders(env) {
  if (MEM.autoProvidersDone) return;
  try {
    await initSchema(env); /* make sure tables exist before the first read/write */
    const providers = await listProviders(env);
    const iso = nowISO();
    /* 1) keyless free provider (Pollinations) */
    if (!providers.some(p => p.preset === 'pollinations')) {
      const fp = FREE_PROVIDER_PRESET.pollinations;
      await upsertProvider(env, {
        id: 'free-pollinations', name: fp.name, preset: 'pollinations', type: fp.type,
        baseUrl: fp.baseUrl, models: [...fp.models], modelMapping: {}, keys: [{
          id: uid(), label: fp.keyLabel, value: 'free-anonymous', enabled: true, status: 'unknown', failCount: 0, coolUntil: 0,
        }],
        weight: 5, priority: 0, enabled: true, notes: fp.notes,
        status: 'unknown', latencyMs: null, testedAt: null, createdAt: iso, updatedAt: iso,
      });
    }
    /* 2) Cloudflare Workers AI binding */
    if (env.AI && !providers.some(p => p.type === 'workers')) {
      await upsertProvider(env, {
        id: 'cf-workers-ai', name: 'Cloudflare Workers AI', preset: 'cfworkers', type: 'workers',
        baseUrl: 'https://workers.ai', models: [...WORKERS_AI_MODELS], modelMapping: {}, keys: [{
          id: uid(), label: 'AI binding', value: 'cf-ai-binding', enabled: true, status: 'unknown', failCount: 0, coolUntil: 0,
        }],
        weight: 10, priority: 0, enabled: true,
        notes: 'مدل‌های اختصاصی Cloudflare از طریق بایندینگ AI — بدون کلید و بدون هزینه اضافه (داخل همان Worker اجرا می‌شود).',
        status: 'unknown', latencyMs: null, testedAt: null, createdAt: iso, updatedAt: iso,
      });
    }
    MEM.autoProvidersDone = true; /* only on success — both writes are idempotent (fixed ids) */
  } catch { /* retried on the next call/isolate */ }
}


/* ============ auth: admin sessions + API keys ============ */

const SESSION_COOKIE = 'gp_admin';
const HEADER_ADMIN = 'X-API-Panel-Admin';

/* ---------- admin password ---------- */
async function getAdminPassState(env) {
  const stored = jsonSafeParse(await getSetting(env, 'admin_pass', null), null);
  if (stored && stored.salt && stored.hash) return { mode: 'stored', stored };
  if (env.ADMIN_PASSWORD) return { mode: 'env' };
  return { mode: 'setup' };
}

async function setAdminPassword(env, pass) {
  const h = await hashPassword(pass);
  await setSettingJson(env, 'admin_pass', h);
}

async function verifyAdminPassword(env, pass) {
  const st = await getAdminPassState(env);
  if (st.mode === 'env') return safeEqual(pass, String(env.ADMIN_PASSWORD));
  if (st.mode === 'setup') return false;
  try {
    const h = await hashPassword(pass, st.stored.salt);
    return safeEqual(h.hash, st.stored.hash);
  } catch { return false; }
}

async function changeAdminPassword(env, current, next) {
  if (!(await verifyAdminPassword(env, current))) return { ok: false, error: 'wrong_current' };
  if (!next || String(next).length < 8) return { ok: false, error: 'too_short' };
  await setAdminPassword(env, String(next));
  return { ok: true };
}

/* ---------- session cookie (HMAC-signed, stateless) ---------- */
async function getSessionSecret(env) {
  let s = await getSetting(env, 'session_secret', null);
  if (!s) { s = randomHex(32); await setSetting(env, 'session_secret', s); }
  return s;
}

async function issueSession(env) {
  const secret = await getSessionSecret(env);
  const site = await getSiteSettings(env);
  const exp = nowMs() + clampInt(site.sessionHours, 1, 24 * 30, 24) * 3600 * 1000;
  const sig = await hmacHex(secret, `admin.${exp}`);
  const token = `${exp}.${sig}`;
  return {
    token,
    cookie: `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${clampInt(site.sessionHours, 1, 24 * 30, 24) * 3600}`,
  };
}
async function verifySession(request, env) {
  const token = parseCookie(request, SESSION_COOKIE);
  if (!token) return false;
  const idx = token.indexOf('.');
  if (idx < 0) return false;
  const exp = token.slice(0, idx), sig = token.slice(idx + 1);
  const expN = parseInt(exp, 10);
  if (isNaN(expN) || expN < nowMs()) return false;
  const secret = await getSessionSecret(env);
  const expect = await hmacHex(secret, `admin.${exp}`);
  return safeEqual(sig, expect);
}
function clearSessionCookie() {
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;
}

/* login rate limit (per isolate, per IP) */
function loginThrottled(ip) {
  const f = MEM.loginFails.get(ip);
  if (!f) return false;
  if (f.until && f.until > nowMs()) return true;
  if (f.until && f.until <= nowMs()) { MEM.loginFails.delete(ip); return false; }
  return false;
}
function recordLoginFail(ip) {
  const f = MEM.loginFails.get(ip) || { n: 0, until: 0 };
  f.n += 1;
  if (f.n >= 5) { f.until = nowMs() + 10 * 60 * 1000; f.n = 0; }
  MEM.loginFails.set(ip, f);
}
function recordLoginOk(ip) { MEM.loginFails.delete(ip); }

/* ---------- admin guard for /api/admin ---------- */
async function requireAdmin(request, env) {
  const ok = await verifySession(request, env);
  if (!ok) return { ok: false, resp: jsonResp(401, { error: 'unauthorized' }) };
  if (request.method !== 'GET' && request.method !== 'HEAD' && request.headers.get(HEADER_ADMIN) !== '1') {
    return { ok: false, resp: jsonResp(403, { error: 'csrf_check_failed' }) };
  }
  return { ok: true };
}

/* ---------- virtual API keys ---------- */
function genVirtualKey() {
  return 'sk-gp-' + randomHex(24);
}
function modelAllowed(allowed, model) {
  if (!allowed || !allowed.length) return true;
  const m = String(model || '').toLowerCase();
  for (const pat of allowed) {
    const p = String(pat).toLowerCase().trim();
    if (!p) continue;
    if (p === m) return true;
    if (p.endsWith('*') && m.startsWith(p.slice(0, -1))) return true;
    if (p.startsWith('*') && m.endsWith(p.slice(1))) return true;
  }
  return false;
}

/* Extract + authenticate the downstream API key from a request.
   Returns { ok, key } or { ok:false, status, message } */
async function authApiRequest(request, env, opts) {
  opts = opts || {};
  let raw = null;
  const authz = request.headers.get('Authorization');
  if (authz && /^Bearer\s+/i.test(authz)) raw = authz.replace(/^Bearer\s+/i, '').trim();
  if (!raw) raw = request.headers.get('x-api-key') || null;
  if (!raw) raw = request.headers.get('x-goog-api-key') || null;
  if (!raw && opts.allowQuery) {
    const u = new URL(request.url);
    raw = u.searchParams.get('key') || u.searchParams.get('api_key') || null;
  }
  if (!raw) return { ok: false, status: 401, message: 'Missing API key. Pass it as: Authorization: Bearer sk-gp-… or x-api-key header.' };

  const hash = await sha256Hex(raw);
  const key = await getApiKeyByHash(env, hash);
  if (!key) return { ok: false, status: 401, message: 'Invalid API key.' };
  if (!key.enabled) return { ok: false, status: 403, message: 'This API key has been disabled.' };
  if (key.expiresAt) {
    const t = new Date(key.expiresAt + (String(key.expiresAt).length === 10 ? 'T23:59:59Z' : '')).getTime();
    if (!isNaN(t) && t < nowMs()) return { ok: false, status: 403, message: 'This API key has expired.' };
  }
  return { ok: true, key };
}

/* Quota / rpm / model-permission pre-checks */
async function checkKeyLimits(env, key, model) {
  if (model && !modelAllowed(key.allowedModels, model)) {
    return { ok: false, status: 403, message: `Model "${model}" is not allowed for this API key.` };
  }
  if (key.quotaRequests > 0 && key.usedRequests >= key.quotaRequests) {
    return { ok: false, status: 429, message: 'Request quota exhausted for this API key.' };
  }
  if (key.quotaTokens > 0 && key.usedTokens >= key.quotaTokens) {
    return { ok: false, status: 429, message: 'Token quota exhausted for this API key.' };
  }
  if (key.quotaUsd > 0 && key.usedUsd >= key.quotaUsd) {
    return { ok: false, status: 402, message: 'Credit (USD) quota exhausted for this API key.' };
  }
  if (key.rpmLimit > 0) {
    /* in-memory sliding window — nanoseconds instead of a D1 COUNT
       round-trip on every request (see rpmAllowed in 01_util) */
    if (!rpmAllowed(key.id, key.rpmLimit)) {
      return { ok: false, status: 429, message: `Rate limit exceeded (max ${key.rpmLimit} requests/minute).` };
    }
  }
  return { ok: true };
}


/* ============ pricing & token estimation ============
   Prices are USD per 1M tokens (input / output) — approximate
   public list prices, provided as EDITABLE defaults. Admin can
   override any model from Settings → Pricing. */

const DEFAULT_PRICING = {
  /* OpenAI */
  'gpt-4o': { in: 2.5, out: 10 },
  'gpt-4o-mini': { in: 0.15, out: 0.6 },
  'gpt-4.1': { in: 2.0, out: 8.0 },
  'gpt-4.1-mini': { in: 0.4, out: 1.6 },
  'gpt-4.1-nano': { in: 0.1, out: 0.4 },
  'gpt-4-turbo': { in: 10, out: 30 },
  'gpt-4': { in: 30, out: 60 },
  'gpt-3.5-turbo': { in: 0.5, out: 1.5 },
  'o1': { in: 15, out: 60 },
  'o1-mini': { in: 1.1, out: 4.4 },
  'o3': { in: 2, out: 8 },
  'o3-mini': { in: 1.1, out: 4.4 },
  'o4-mini': { in: 1.1, out: 4.4 },
  'gpt-5': { in: 1.25, out: 10 },
  'gpt-5-mini': { in: 0.25, out: 2 },
  'gpt-5-nano': { in: 0.05, out: 0.4 },
  'text-embedding-3-small': { in: 0.02, out: 0 },
  'text-embedding-3-large': { in: 0.13, out: 0 },
  'text-embedding-ada-002': { in: 0.1, out: 0 },
  /* Anthropic */
  'claude-opus-4-1': { in: 15, out: 75 },
  'claude-opus-4': { in: 15, out: 75 },
  'claude-sonnet-4-5': { in: 3, out: 15 },
  'claude-sonnet-4': { in: 3, out: 15 },
  'claude-haiku-4-5': { in: 1, out: 5 },
  'claude-3-7-sonnet': { in: 3, out: 15 },
  'claude-3-5-sonnet': { in: 3, out: 15 },
  'claude-3-5-haiku': { in: 0.8, out: 4 },
  'claude-3-opus': { in: 15, out: 75 },
  'claude-3-haiku': { in: 0.25, out: 1.25 },
  /* Google Gemini */
  'gemini-2.5-pro': { in: 1.25, out: 10 },
  'gemini-2.5-flash': { in: 0.3, out: 2.5 },
  'gemini-2.5-flash-lite': { in: 0.1, out: 0.4 },
  'gemini-2.0-flash': { in: 0.1, out: 0.4 },
  'gemini-2.0-flash-lite': { in: 0.075, out: 0.3 },
  'gemini-1.5-pro': { in: 1.25, out: 5 },
  'gemini-1.5-flash': { in: 0.075, out: 0.3 },
  'text-embedding-004': { in: 0, out: 0 },
  /* DeepSeek */
  'deepseek-chat': { in: 0.27, out: 1.1 },
  'deepseek-reasoner': { in: 0.55, out: 2.19 },
  /* Groq */
  'llama-3.3-70b-versatile': { in: 0.59, out: 0.79 },
  'llama-3.1-8b-instant': { in: 0.05, out: 0.08 },
  /* Mistral */
  'mistral-large-latest': { in: 2, out: 6 },
  'mistral-small-latest': { in: 0.2, out: 0.6 },
  'open-mistral-nemo': { in: 0.15, out: 0.15 },
  /* xAI */
  'grok-4': { in: 3, out: 15 },
  'grok-3': { in: 3, out: 15 },
  'grok-3-mini': { in: 0.3, out: 0.5 },
  'grok-2': { in: 2, out: 10 },
};

async function getPricingOverrides(env) {
  return getSettingJson(env, 'pricing_overrides', {});
}
async function savePricingOverrides(env, obj) {
  await setSettingJson(env, 'pricing_overrides', obj || {});
}

function lookupPrice(model, overrides) {
  const m = String(model || '').toLowerCase();
  if (m && overrides && overrides[m] != null) return overrides[m];
  if (m && DEFAULT_PRICING[m] != null) return DEFAULT_PRICING[m];
  /* family fallback: longest table key that the model starts with */
  const keys = Object.keys({ ...(overrides || {}), ...DEFAULT_PRICING }).sort((a, b) => b.length - a.length);
  for (const k of keys) {
    if (m === k || m.startsWith(k + '-') || m.startsWith(k + ':')) {
      return (overrides && overrides[k]) || DEFAULT_PRICING[k];
    }
  }
  return null;
}
function computeCost(model, inTok, outTok, overrides) {
  const p = lookupPrice(model, overrides);
  if (!p) return 0;
  const c = ((inTok || 0) * (p.in || 0) + (outTok || 0) * (p.out || 0)) / 1e6;
  return fmtCost(c);
}
/* rough estimate when upstream reports no usage */
function estimateTokens(str) {
  if (!str) return 0;
  return Math.max(1, Math.ceil(String(str).length / 4));
}
function estimateRequestTokens(messages) {
  try {
    return estimateTokens(JSON.stringify(messages || ''));
  } catch { return 0; }
}


/* ================================================================
   Model intelligence — capability detection, categorization and
   smart request analysis
   ----------------------------------------------------------------
   - detectModelCaps(name)  → capability list for any model id
   - categorizeModel(name)  → { caps, primary } grouping category
   - analyzeChatBody(body)  → what the request actually needs
     (vision / audio / web-search / tools …)
   - smartSwapModel(...)    → pick the best replacement model when the
     requested one cannot serve what the request needs. This is what
     makes the router "understand" requests: a chat that suddenly
     carries images, an audio part or a web-search tool is re-routed
     in-memory (a fraction of a millisecond) to a model that supports
     it — no extra network round-trip is added to the hot path.
   ================================================================ */

/* ---------- capability & category registry ----------
   Order matters: exclusive categories are detected first and stop
   further matching (an embedding model is not also a chat model). */
const MODEL_CAPS = {
  chat:      { fa: 'گفتگو و چت',        en: 'Chat' },
  vision:    { fa: 'بینایی (تصویر)',     en: 'Vision' },
  reasoning: { fa: 'استدلال',            en: 'Reasoning' },
  code:      { fa: 'کدنویسی',           en: 'Coding' },
  websearch: { fa: 'جستجوی وب',          en: 'Web search' },
  stt:       { fa: 'گفتار به متن',       en: 'Speech to text' },
  tts:       { fa: 'متن به گفتار',       en: 'Text to speech' },
  audiochat: { fa: 'گفتگوی صوتی',       en: 'Voice chat' },
  embed:     { fa: 'برداری (Embedding)', en: 'Embeddings' },
  rerank:    { fa: 'رتبه‌بندی مجدد',     en: 'Rerank' },
  imagegen:  { fa: 'تولید تصویر',        en: 'Image generation' },
  video:     { fa: 'تولید ویدئو',       en: 'Video generation' },
  moderation:{ fa: 'ایمنی محتوا',        en: 'Moderation' },
};
const CAP_ORDER = ['stt', 'tts', 'imagegen', 'video', 'embed', 'rerank', 'moderation',
  'audiochat', 'websearch', 'code', 'reasoning', 'vision', 'chat'];

/* ---------- detection rules (lowercase model-id matching) ---------- */
const EXCLUSIVE_RULES = [
  ['embed', /embed|(^|[^a-z])bge([^a-z]|$)|gte-|(^|[^a-z])e5([^a-z]|$)|voyage|jina-embed|nomic-embed|sfr-|(^|[^a-z])bert([^a-z]|$)|colbert/],
  ['rerank', /rerank/],
  ['moderation', /moderation|llama-guard|llamaguard|shield(-|_|$)|guardrails?/],
  ['imagegen', /dall-e|dalle|imagen|flux|stable-diffusion|stable_diffusion|sdxl|(^|[^a-z])sd3|seedream|ideogram|recraft|kandinsky|midjourney|gpt-image|wanx|irag|playground-v|photon/],
  ['video', /sora|veo-|(^|[^a-z])kling([^a-z]|$)|hailuo|wan-?2|(^|[^a-z])wanx?r?[^a-z]*video|cogvideo|video-|-video$|seedance|anim-?diff|ltx-video|hunyuan-video/],
  ['stt', /whisper|transcri|speech-?to-?text|(^|[^a-z])stt([^a-z]|$)|canary|parakeet|seamless-|voxtail|scribe/],
  ['tts', /(^|[^a-z])tts([^a-z]|$)|(^|[^a-z])tts-|-tts$|eleven|xtts|(^|[^a-z])bark([^a-z]|$)|speech-0|speech-1|speech-2|minimax-speech|kokoro|piper/],
];
const ADDITIVE_RULES = [
  ['websearch', /search|sonar|online|grounding|deep-research|research/],
  ['reasoning', /(^|[^a-z0-9])(o1|o3|o4)([^a-z0-9]|$)|r1$|r1-|-r1|qwq|thinking|reason|magistral|reflect/],
  ['code', /codestral|devstral|starcoder|codegemma|codellama|coder|code-|-code|codeium|swe-/],
  ['vision', /vision|-vl$|-vl-|(^|[^a-z])vl([^a-z]|$)|llava|pixtral|moondream|idefics|intern-?vl|cogvlm|minicpm-?v|glm-4v|gpt-4o|gpt-4\.1|gpt-4-turbo|gpt-5|gpt-oss|claude-3|claude-4|claude-sonnet|claude-opus|claude-haiku|gemini|grok-4|grok-2-vision|qwen[^ ]*vl|gemma-3|gemma-3n|llama-3\.2-vision|llama-4|granite-vision|granite-3|step-1v|step-3|ernie.*vl|doubao-seed|seed-1\.6|mistral-small-3[._]1/],
  ['audiochat', /audio-preview|audio-|-voice$|glm-4-voice|moshi|realtime|gpt-realtime|omni/],
];

/* caps for a model id — cached in-memory (hot path) */
const _capsCache = new Map();
function detectModelCaps(name) {
  const id = String(name || '').toLowerCase();
  if (!id) return ['chat'];
  const hit = _capsCache.get(id);
  if (hit) return hit;
  let caps = null;
  for (const [cap, re] of EXCLUSIVE_RULES) {
    if (re.test(id)) { caps = [cap]; break; }
  }
  if (!caps) {
    caps = ['chat'];
    for (const [cap, re] of ADDITIVE_RULES) if (re.test(id)) caps.push(cap);
    /* frontier reasoning models accept images too */
    if (caps.includes('reasoning') && /(^|[^a-z0-9])(o1|o3|o4)([^a-z0-9]|$)/.test(id) && !/-mini/.test(id)) {
      if (!caps.includes('vision')) caps.push('vision');
    }
  }
  if (_capsCache.size > 4000) _capsCache.clear();
  _capsCache.set(id, caps);
  return caps;
}

/* vision-specialized ids (llava, -vl, vision…) group under بینایی;
   general assistants (gpt-4o, claude, gemini …) stay گفتگو with a badge */
const VISION_PRIMARY_RE = /vision|-vl$|-vl-|(^|[^a-z])vl([^a-z]|$)|llava|pixtral|moondream|idefics|intern-?vl|cogvlm|glm-4v|step-1v|minicpm-?v/;

/* primary grouping category for the catalog UI */
function categorizeModel(name) {
  const caps = detectModelCaps(name);
  const id = String(name || '').toLowerCase();
  for (const c of CAP_ORDER) {
    if (!caps.includes(c) || c === 'chat') continue;
    if (c === 'vision') return VISION_PRIMARY_RE.test(id) ? { caps, primary: 'vision' } : { caps, primary: 'chat' };
    return { caps, primary: c };
  }
  return { caps, primary: 'chat' };
}

/* ---------- request analysis ----------
   Reads an already-parsed chat body (openai / anthropic / gemini
   ingest format) and derives the capabilities it actually needs. */
function analyzeChatBody(body, ingest) {
  const out = { needs: [], signals: [], stream: false };
  if (!body || typeof body !== 'object') return out;
  out.stream = !!body.stream;

  const pushNeed = cap => { if (!out.needs.includes(cap)) { out.needs.push(cap); out.signals.push(cap); } };

  /* --- web search intent (the "mid-work" detector) --- */
  const tools = Array.isArray(body.tools) ? body.tools : null;
  if (body.web_search_options || body.google_search_options || body.search_parameters) pushNeed('websearch');
  if (tools) {
    for (const t of tools) {
      if (!t || typeof t !== 'object') continue;
      const type = String(t.type || '').toLowerCase();
      const fn = t.function && t.function.name ? String(t.function.name).toLowerCase() : '';
      if (type.startsWith('web_search') || type.includes('google_search') || type.includes('web_fetch') ||
          /web[-_]?search/.test(fn) || type.includes('search')) pushNeed('websearch');
      /* gemini native tool shape: { google_search: {} } / { web_search: {} } */
      for (const k of Object.keys(t)) {
        if (/^(google|web)[-_]?search$/i.test(k) || /search/.test(k) && typeof t[k] === 'object' && !t.function) pushNeed('websearch');
      }
    }
  }

  /* --- multimodal parts inside messages (openai / anthropic / gemini) --- */
  const messages = Array.isArray(body.messages) ? body.messages : (Array.isArray(body.contents) ? body.contents : []);
  for (const m of messages) {
    if (!m || typeof m !== 'object') continue;
    if (ingest === 'anthropic' && Array.isArray(m.content)) {
      for (const part of m.content) {
        if (!part || typeof part !== 'object') continue;
        const pt = String(part.type || '').toLowerCase();
        if (pt === 'image' || pt.includes('image')) pushNeed('vision');
        if (pt === 'audio' || pt.startsWith('input_audio')) pushNeed('audiochat');
      }
    } else if (Array.isArray(m.content) || Array.isArray(m.parts)) {
      const parts = Array.isArray(m.parts) ? m.parts : m.content; /* gemini uses .parts */
      for (const part of parts) {
        if (!part || typeof part !== 'object') continue;
        const keys = Object.keys(part);
        if (keys.includes('inline_data') || keys.includes('inlineData') || keys.includes('file_data') || keys.includes('fileData')) {
          const blob = part.inline_data || part.inlineData || part.file_data || part.fileData || {};
          const mt = String(blob.mime_type || blob.mimeType || '').toLowerCase();
          if (mt.startsWith('image')) pushNeed('vision');
          if (mt.startsWith('audio')) pushNeed('audiochat');
          if (mt.startsWith('video')) pushNeed('vision');
        }
        const pt = String(part.type || '').toLowerCase();
        if (pt === 'image_url' || pt === 'input_image' || pt === 'image') pushNeed('vision');
        if (pt === 'input_audio' || pt === 'audio' || pt === 'input_video') pushNeed('audiochat');
        if (pt === 'file' || pt === 'file_data' || pt === 'input_file') pushNeed('vision');
      }
    }
  }

  /* --- requested output modalities (audio reply) --- */
  if (Array.isArray(body.modalities) && body.modalities.some(x => String(x).toLowerCase() === 'audio')) pushNeed('audiochat');
  if (body.modalities === 'audio' || body.audio) pushNeed('audiochat');

  /* --- model name itself asking for search --- */
  const model = String(body.model || '').toLowerCase();
  if (model && /search|sonar|online|research/.test(model) && !out.needs.includes('websearch')) pushNeed('websearch');

  return out;
}

/* capability required by a non-chat endpoint */
function capForEndpoint(kind) {
  switch (kind) {
    case 'embeddings': return 'embed';
    case 'transcriptions': case 'translations': return 'stt';
    case 'speech': return 'tts';
    case 'images': case 'images_edits': return 'imagegen';
    case 'videos': return 'video';
    case 'rerank': return 'rerank';
    case 'moderations': return 'moderation';
    default: return null;
  }
}

/* ---------- smart swap ----------
   Find the best replacement model that has ALL `needCaps`.
   Order: 1) models of the same provider that serves the requested
   model (keeps channel affinity), 2) global best by provider score.
   Candidates must respect the API key's allowed-model patterns. */
function smartSwapModel(providers, requestedModel, needCaps, apiKey) {
  if (!needCaps || !needCaps.length) return null;
  const hasAll = id => needCaps.every(c => detectModelCaps(id).includes(c));
  if (hasAll(String(requestedModel || ''))) return null; /* already fine */

  const servedBy = new Map(); /* providerId -> Set(models) */
  const allProviders = [];
  for (const p of providers || []) {
    if (!p || !p.enabled) continue;
    const activeKeys = (p.keys || []).filter(k => k.enabled !== false && k.value);
    if (!activeKeys.length) continue;
    const names = new Set([...(p.models || []), ...Object.keys(p.modelMapping || {})]);
    if (requestedModel && names.has(requestedModel)) servedBy.set(p.id, p);
    allProviders.push(p);
  }

  const allowed = apiKey && apiKey.allowedModels && apiKey.allowedModels.length ? apiKey.allowedModels : null;
  const okModel = id => !allowed || modelAllowed(allowed, id);
  /* candidate ranking: models specialized in the needed capability
     first (e.g. a -vl model for vision), then the longest id (flagship) */
  const rankCands = cands => cands.sort((a, b) => {
    const sa = needCaps.includes(categorizeModel(a).primary) ? 1 : 0;
    const sb = needCaps.includes(categorizeModel(b).primary) ? 1 : 0;
    if (sa !== sb) return sb - sa;
    return b.length - a.length;
  });

  /* 1) same-provider candidates (best score first) */
  const sameProv = [...servedBy.values()].sort((a, b) => providerScore(b) - providerScore(a));
  for (const p of sameProv) {
    const cands = rankCands([...(p.models || []), ...Object.keys(p.modelMapping || {})].filter(hasAll));
    for (const c of cands) if (okModel(c)) return { model: c, providerId: p.id };
  }
  /* 2) global candidates */
  const ranked = [...allProviders].sort((a, b) => providerScore(b) - providerScore(a));
  for (const p of ranked) {
    const cands = rankCands([...(p.models || []), ...Object.keys(p.modelMapping || {})].filter(hasAll));
    for (const c of cands) if (okModel(c)) return { model: c, providerId: p.id };
  }
  return null;
}

/* compact swap note persisted in the logs: "from → to [caps]" */
function swapNote(from, to, needCaps) {
  const caps = (needCaps || []).map(c => MODEL_CAPS[c] ? MODEL_CAPS[c].fa : c).join('، ');
  return `${from}→${to}${caps ? ' · ' + caps : ''}`;
}


/* ================================================================
   Format conversion engine
   ------------------------
   IR (internal representation) lets any ingest format be served by
   any upstream engine:
     ingest:  OpenAI | Anthropic | Gemini  →  IR
     upstream engine: openai | anthropic | gemini  ←  IR
   Same-format requests are passed through untouched (only the model
   name and auth headers are rewritten), so zero conversion loss in
   the common case.
   ================================================================ */

/* ---------- SSE parsing / writing ---------- */
class SSEParser {
  constructor() { this.buf = ''; this.done = false; }
  /* feed a string chunk, returns array of {data:str} events (without [DONE]) */
  feed(text) {
    this.buf += text;
    const out = [];
    let idx;
    while ((idx = this.buf.indexOf('\n\n')) >= 0) {
      const raw = this.buf.slice(0, idx);
      this.buf = this.buf.slice(idx + 2);
      const dataLines = [];
      for (const line of raw.split('\n')) {
        if (line.startsWith('data:')) dataLines.push(line.slice(5).replace(/^ /, ''));
        else if (line.startsWith('event:')) { /* keep protocol-agnostic */ }
      }
      if (!dataLines.length) continue;
      const data = dataLines.join('\n');
      if (data.trim() === '[DONE]') { this.done = true; continue; }
      out.push(data);
    }
    return out;
  }
  flush() {
    const rest = this.buf.trim();
    this.buf = '';
    if (!rest || !rest.startsWith('data:')) return [];
    const data = rest.split('\n').filter(l => l.startsWith('data:')).map(l => l.slice(5).replace(/^ /, '')).join('\n');
    if (!data || data.trim() === '[DONE]') return [];
    return [data];
  }
}
function sseLine(obj) { return 'data: ' + JSON.stringify(obj) + '\n\n'; }

/* ================================================================
   REQUEST converters  (X → IR)
   ================================================================ */
function parseDataUrl(u) {
  const m = /^data:([^;]+);base64,(.*)$/s.exec(String(u || ''));
  return m ? { mime: m[1], data: m[2] } : null;
}
function openaiContentToParts(content) {
  if (typeof content === 'string') return [{ t: 'text', text: content }];
  if (!Array.isArray(content)) return [];
  const parts = [];
  for (const c of content) {
    if (!c || typeof c !== 'object') continue;
    if (c.type === 'text' && c.text != null) parts.push({ t: 'text', text: String(c.text) });
    else if (c.type === 'image_url' && c.image_url) {
      const url = c.image_url.url || '';
      const d = parseDataUrl(url);
      if (d) parts.push({ t: 'image', mime: d.mime, data: d.data });
      else if (url) parts.push({ t: 'image_url', url });
    }
  }
  if (parts.length) return parts;
  return [{ t: 'text', text: '' }];
}

function openaiReqToIR(body) {
  const ir = {
    model: body.model, stream: !!body.stream,
    system: '', messages: [],
    maxTokens: body.max_tokens != null ? body.max_tokens : (body.max_completion_tokens != null ? body.max_completion_tokens : null),
    temperature: body.temperature, topP: body.top_p,
    stop: Array.isArray(body.stop) ? body.stop : (body.stop != null ? [body.stop] : null),
    tools: [], toolChoice: null, jsonMode: false, raw: body,
  };
  for (const m of body.messages || []) {
    const role = m.role === 'assistant' ? 'assistant' : (m.role === 'tool' ? 'tool' : 'user');
    if (m.role === 'system' || m.role === 'developer') {
      ir.system += (ir.system ? '\n' : '') + (typeof m.content === 'string' ? m.content : (openaiContentToParts(m.content).map(p => p.text || '').join('\n')));
      continue;
    }
    if (role === 'tool') {
      ir.messages.push({ role: 'tool', parts: [{ t: 'tool_result', id: m.tool_call_id || '', content: typeof m.content === 'string' ? m.content : JSON.stringify(m.content ?? '') }] });
      continue;
    }
    const parts = openaiContentToParts(m.content);
    if (role === 'assistant' && Array.isArray(m.tool_calls)) {
      for (const tc of m.tool_calls) {
        if (!tc || !tc.function) continue;
        let args = {};
        try { args = JSON.parse(tc.function.arguments || '{}'); } catch { args = {}; }
        parts.push({ t: 'tool_use', id: tc.id || ('call_' + randomHex(8)), name: tc.function.name, args });
      }
    }
    ir.messages.push({ role, parts });
  }
  if (Array.isArray(body.tools)) {
    for (const t of body.tools) {
      if (t && t.type === 'function' && t.function) ir.tools.push({ name: t.function.name, desc: t.function.description || '', params: t.function.parameters || { type: 'object', properties: {} } });
    }
  }
  if (body.tool_choice === 'auto' || body.tool_choice === 'none' || body.tool_choice === 'required') ir.toolChoice = body.tool_choice;
  else if (body.tool_choice && body.tool_choice.function && body.tool_choice.function.name) ir.toolChoice = { name: body.tool_choice.function.name };
  if (body.response_format && (body.response_format.type === 'json_object' || (body.response_format.type === 'json_schema'))) ir.jsonMode = true;
  return ir;
}

function anthropicReqToIR(body) {
  const ir = {
    model: body.model, stream: !!body.stream,
    system: '', messages: [],
    maxTokens: body.max_tokens != null ? body.max_tokens : null,
    temperature: body.temperature, topP: body.top_p,
    stop: Array.isArray(body.stop_sequences) ? body.stop_sequences : null,
    tools: [], toolChoice: null, jsonMode: false, raw: body,
  };
  const sys = body.system;
  if (typeof sys === 'string') ir.system = sys;
  else if (Array.isArray(sys)) ir.system = sys.map(b => b.text || '').join('\n');
  for (const m of body.messages || []) {
    const role = m.role === 'assistant' ? 'assistant' : 'user';
    let content = m.content;
    if (typeof content === 'string') content = [{ type: 'text', text: content }];
    const parts = [];
    for (const b of content || []) {
      if (b.type === 'text') parts.push({ t: 'text', text: b.text || '' });
      else if (b.type === 'image' && b.source) {
        if (b.source.type === 'base64') parts.push({ t: 'image', mime: b.source.media_type || 'image/png', data: b.source.data });
        else if (b.source.type === 'url') parts.push({ t: 'image_url', url: b.source.url });
      } else if (b.type === 'tool_use') parts.push({ t: 'tool_use', id: b.id, name: b.name, args: b.input || {} });
      else if (b.type === 'tool_result') {
        let txt = '';
        if (typeof b.content === 'string') txt = b.content;
        else if (Array.isArray(b.content)) txt = b.content.map(x => x.text || '').join('\n');
        parts.push({ t: 'tool_result', id: b.tool_use_id, name: b.name || '', content: txt, isError: !!b.is_error });
      }
      /* 'thinking' blocks are dropped */
    }
    ir.messages.push({ role, parts });
  }
  for (const t of body.tools || []) ir.tools.push({ name: t.name, desc: t.description || '', params: t.input_schema || { type: 'object', properties: {} } });
  if (body.tool_choice) {
    if (body.tool_choice.type === 'auto' || body.tool_choice.type === 'none' || body.tool_choice.type === 'any') ir.toolChoice = body.tool_choice.type === 'any' ? 'required' : body.tool_choice.type;
    else if (body.tool_choice.type === 'tool' && body.tool_choice.name) ir.toolChoice = { name: body.tool_choice.name };
  }
  return ir;
}

function geminiReqToIR(body) {
  const ir = {
    model: body.model, stream: !!body.stream,
    system: '', messages: [],
    maxTokens: null, temperature: null, topP: null, stop: null,
    tools: [], toolChoice: null, jsonMode: false, raw: body,
  };
  const g = body.generationConfig || {};
  ir.maxTokens = g.maxOutputTokens != null ? g.maxOutputTokens : null;
  ir.temperature = g.temperature != null ? g.temperature : null;
  ir.topP = g.topP != null ? g.topP : null;
  ir.stop = Array.isArray(g.stopSequences) ? g.stopSequences : null;
  if (g.responseMimeType === 'application/json') ir.jsonMode = true;
  const si = body.systemInstruction;
  if (si) {
    if (typeof si === 'string') ir.system = si;
    else if (si.parts) ir.system = si.parts.map(p => p.text || '').join('\n');
  }
  for (const c of body.contents || []) {
    const role = c.role === 'model' ? 'assistant' : 'user';
    const parts = [];
    for (const p of c.parts || []) {
      if (p.text != null) parts.push({ t: 'text', text: String(p.text) });
      else if (p.inlineData) parts.push({ t: 'image', mime: p.inlineData.mimeType || 'image/png', data: p.inlineData.data });
      else if (p.fileData && p.fileData.fileUri) parts.push({ t: 'image_url', url: p.fileData.fileUri });
      else if (p.functionCall) parts.push({ t: 'tool_use', id: p.functionCall.__id || ('call_' + (p.functionCall.name || '') + '_' + parts.length), name: p.functionCall.name, args: p.functionCall.args || {} });
      else if (p.functionResponse) parts.push({ t: 'tool_result', id: p.functionResponse.__id || '', name: p.functionResponse.name || '', content: typeof p.functionResponse.response === 'string' ? p.functionResponse.response : JSON.stringify(p.functionResponse.response ?? '') });
    }
    ir.messages.push({ role, parts });
  }
  for (const t of body.tools || []) {
    for (const d of (t.functionDeclarations || [])) ir.tools.push({ name: d.name, desc: d.description || '', params: d.parameters || { type: 'object', properties: {} } });
  }
  return ir;
}

/* ================================================================
   REQUEST converters  (IR → engine body)
   ================================================================ */
function irToOpenaiBody(ir) {
  const out = { model: ir.model, messages: [] };
  if (ir.stream) out.stream = true;
  if (ir.system) out.messages.push({ role: 'system', content: ir.system });
  for (const m of ir.messages) {
    if (m.role === 'tool') { for (const p of m.parts) out.messages.push({ role: 'tool', tool_call_id: p.id, content: p.content }); continue; }
    const texts = [], images = [], toolUses = [], toolResults = [];
    for (const p of m.parts) {
      if (p.t === 'text') texts.push(p.text);
      else if (p.t === 'image') images.push({ type: 'image_url', image_url: { url: `data:${p.mime};base64,${p.data}` } });
      else if (p.t === 'image_url') images.push({ type: 'image_url', image_url: { url: p.url } });
      else if (p.t === 'tool_use') toolUses.push(p);
      else if (p.t === 'tool_result') toolResults.push(p);
    }
    if (m.role === 'assistant') {
      if (images.length) { /* assistant images not supported in openai — append as text */ }
      const msg = { role: 'assistant', content: texts.join('\n') || null };
      if (toolUses.length) {
        msg.tool_calls = toolUses.map(tc => ({ id: tc.id, type: 'function', function: { name: tc.name, arguments: JSON.stringify(tc.args || {}) } }));
      }
      out.messages.push(msg);
    } else {
      /* user: merge tool_results (as tool messages) + then user content */
      for (const tr of toolResults) out.messages.push({ role: 'tool', tool_call_id: tr.id, content: tr.content });
      const content = [];
      for (const t of texts) content.push({ type: 'text', text: t });
      for (const im of images) content.push(im);
      if (!content.length) content.push({ type: 'text', text: '' });
      const usePlain = content.length === 1 && content[0].type === 'text';
      out.messages.push({ role: 'user', content: usePlain ? content[0].text : content });
    }
  }
  if (ir.maxTokens != null) out.max_tokens = ir.maxTokens;
  if (ir.temperature != null) out.temperature = ir.temperature;
  if (ir.topP != null) out.top_p = ir.topP;
  if (ir.stop) out.stop = ir.stop;
  if (ir.tools.length) {
    out.tools = ir.tools.map(t => ({ type: 'function', function: { name: t.name, description: t.desc, parameters: t.params } }));
    if (ir.toolChoice === 'auto' || ir.toolChoice === 'none' || ir.toolChoice === 'required') out.tool_choice = ir.toolChoice;
    else if (ir.toolChoice && ir.toolChoice.name) out.tool_choice = { type: 'function', function: { name: ir.toolChoice.name } };
  }
  if (ir.jsonMode) out.response_format = { type: 'json_object' };
  return out;
}

function irToAnthropicBody(ir) {
  const out = { model: ir.model, max_tokens: ir.maxTokens != null ? ir.maxTokens : 4096, messages: [] };
  if (ir.stream) out.stream = true;
  if (ir.system) out.system = ir.system;
  if (ir.temperature != null) out.temperature = ir.temperature;
  if (ir.topP != null) out.top_p = ir.topP;
  if (ir.stop) out.stop_sequences = ir.stop;
  for (const m of ir.messages) {
    const role = m.role === 'assistant' ? 'assistant' : 'user';
    if (m.role === 'tool') {
      const blocks = m.parts.map(p => ({ type: 'tool_result', tool_use_id: p.id, content: p.content || '' }));
      const last = out.messages[out.messages.length - 1];
      if (last && last.role === 'user') last.content.push(...blocks);
      else out.messages.push({ role: 'user', content: blocks });
      continue;
    }
    const blocks = [];
    for (const p of m.parts) {
      if (p.t === 'text') blocks.push({ type: 'text', text: p.text });
      else if (p.t === 'image') blocks.push({ type: 'image', source: { type: 'base64', media_type: p.mime, data: p.data } });
      else if (p.t === 'image_url') blocks.push({ type: 'text', text: `[image: ${p.url}]` });
      else if (p.t === 'tool_use') blocks.push({ type: 'tool_use', id: p.id, name: p.name, input: p.args || {} });
      else if (p.t === 'tool_result') blocks.push({ type: 'tool_result', tool_use_id: p.id, content: p.content || '' });
    }
    const last = out.messages[out.messages.length - 1];
    if (last && last.role === role) last.content.push(...blocks);
    else out.messages.push({ role, content: blocks.length ? blocks : [{ type: 'text', text: '' }] });
  }
  /* anthropic requires first message to be user */
  if (out.messages.length && out.messages[0].role !== 'user') {
    out.messages.unshift({ role: 'user', content: [{ type: 'text', text: '' }] });
  }
  if (ir.tools.length) {
    out.tools = ir.tools.map(t => ({ name: t.name, description: t.desc, input_schema: t.params }));
    if (ir.toolChoice === 'auto' || ir.toolChoice === 'none') out.tool_choice = { type: ir.toolChoice };
    else if (ir.toolChoice === 'required') out.tool_choice = { type: 'any' };
    else if (ir.toolChoice && ir.toolChoice.name) out.tool_choice = { type: 'tool', name: ir.toolChoice.name };
  }
  return out;
}

function irToGeminiBody(ir) {
  const out = { contents: [] };
  const gc = {};
  if (ir.maxTokens != null) gc.maxOutputTokens = ir.maxTokens;
  if (ir.temperature != null) gc.temperature = ir.temperature;
  if (ir.topP != null) gc.topP = ir.topP;
  if (ir.stop) gc.stopSequences = ir.stop;
  if (ir.jsonMode) gc.responseMimeType = 'application/json';
  if (Object.keys(gc).length) out.generationConfig = gc;
  if (ir.system) out.systemInstruction = { parts: [{ text: ir.system }] };
  const pushParts = (role, parts) => {
    const gparts = [];
    for (const p of parts) {
      if (p.t === 'text') gparts.push({ text: p.text });
      else if (p.t === 'image') gparts.push({ inlineData: { mimeType: p.mime, data: p.data } });
      else if (p.t === 'image_url') gparts.push({ fileData: { fileUri: p.url } });
      else if (p.t === 'tool_use') gparts.push({ functionCall: { name: p.name, args: p.args || {} } });
      else if (p.t === 'tool_result') gparts.push({ functionResponse: { name: p.name, response: { result: p.content || '' } } });
    }
    if (!gparts.length) gparts.push({ text: '' });
    const last = out.contents[out.contents.length - 1];
    if (last && last.role === role) last.parts.push(...gparts);
    else out.contents.push({ role, parts: gparts });
  };
  for (const m of ir.messages) {
    const role = m.role === 'assistant' ? 'model' : 'user';
    pushParts(role, m.parts);
  }
  if (ir.tools.length) out.tools = [{ functionDeclarations: ir.tools.map(t => ({ name: t.name, description: t.desc, parameters: t.params })) }];
  return out;
}

/* ================================================================
   RESPONSE converters (engine response → IRR)
   ================================================================ */
function openaiRespToIRR(j) {
  const ch = (j.choices && j.choices[0]) || {};
  const msg = ch.message || {};
  const irr = { text: '', toolCalls: [], finish: ch.finish_reason || 'stop', usage: { in: 0, out: 0 } };
  if (typeof msg.content === 'string') irr.text = msg.content;
  else if (Array.isArray(msg.content)) irr.text = msg.content.map(c => c.text || '').join('');
  for (const tc of msg.tool_calls || []) {
    if (!tc || !tc.function) continue;
    let args = {};
    try { args = JSON.parse(tc.function.arguments || '{}'); } catch { args = {}; }
    irr.toolCalls.push({ id: tc.id || ('call_' + randomHex(8)), name: tc.function.name, args });
  }
  if (j.usage) { irr.usage.in = j.usage.prompt_tokens || 0; irr.usage.out = j.usage.completion_tokens || 0; }
  return irr;
}
function irrToOpenaiResp(irr, model) {
  const msg = { role: 'assistant', content: irr.text || null };
  if (irr.toolCalls && irr.toolCalls.length) {
    msg.tool_calls = irr.toolCalls.map(tc => ({ id: tc.id, type: 'function', function: { name: tc.name, arguments: JSON.stringify(tc.args || {}) } }));
  }
  if (msg.content == null && !msg.tool_calls) msg.content = '';
  return {
    id: 'chatcmpl-' + randomHex(12), object: 'chat.completion', created: Math.floor(nowMs() / 1000), model: model || 'api-panel',
    choices: [{ index: 0, message: msg, finish_reason: irr.toolCalls && irr.toolCalls.length ? 'tool_calls' : (irr.finish || 'stop') }],
    usage: { prompt_tokens: irr.usage.in || 0, completion_tokens: irr.usage.out || 0, total_tokens: (irr.usage.in || 0) + (irr.usage.out || 0) },
  };
}

function anthropicRespToIRR(j) {
  const irr = { text: '', toolCalls: [], finish: 'stop', usage: { in: 0, out: 0 } };
  for (const b of j.content || []) {
    if (b.type === 'text') irr.text += b.text || '';
    else if (b.type === 'tool_use') irr.toolCalls.push({ id: b.id, name: b.name, args: b.input || {} });
  }
  const sr = j.stop_reason;
  irr.finish = sr === 'tool_use' ? 'tool_calls' : sr === 'max_tokens' ? 'length' : 'stop';
  if (j.usage) { irr.usage.in = j.usage.input_tokens || 0; irr.usage.out = j.usage.output_tokens || 0; }
  return irr;
}
function irrToAnthropicResp(irr, model) {
  const content = [];
  if (irr.text) content.push({ type: 'text', text: irr.text });
  for (const tc of irr.toolCalls || []) content.push({ type: 'tool_use', id: tc.id, name: tc.name, input: tc.args || {} });
  if (!content.length) content.push({ type: 'text', text: '' });
  return {
    id: 'msg_' + randomHex(12), type: 'message', role: 'assistant', model: model || 'api-panel',
    content,
    stop_reason: irr.toolCalls && irr.toolCalls.length ? 'tool_use' : (irr.finish === 'length' ? 'max_tokens' : 'end_turn'),
    stop_sequence: null,
    usage: { input_tokens: irr.usage.in || 0, output_tokens: irr.usage.out || 0 },
  };
}

function geminiRespToIRR(j) {
  const irr = { text: '', toolCalls: [], finish: 'stop', usage: { in: 0, out: 0 } };
  const cand = (j.candidates && j.candidates[0]) || {};
  for (const p of (cand.content && cand.content.parts) || []) {
    if (p.text != null) irr.text += p.text;
    else if (p.functionCall) irr.toolCalls.push({ id: 'call_' + (p.functionCall.name || 'fn') + '_' + randomHex(4), name: p.functionCall.name, args: p.functionCall.args || {} });
  }
  const fr = cand.finishReason;
  irr.finish = fr === 'MAX_TOKENS' ? 'length' : (irr.toolCalls.length ? 'tool_calls' : 'stop');
  const u = j.usageMetadata || {};
  irr.usage.in = u.promptTokenCount || 0; irr.usage.out = u.candidatesTokenCount || u.totalTokenCount || 0;
  return irr;
}
function irrToGeminiResp(irr, model) {
  const parts = [];
  if (irr.text) parts.push({ text: irr.text });
  for (const tc of irr.toolCalls || []) parts.push({ functionCall: { name: tc.name, args: tc.args || {} } });
  if (!parts.length) parts.push({ text: '' });
  return {
    modelVersion: model || 'api-panel',
    candidates: [{ content: { role: 'model', parts }, finishReason: irr.toolCalls && irr.toolCalls.length ? 'STOP' : (irr.finish === 'length' ? 'MAX_TOKENS' : 'STOP'), index: 0 }],
    usageMetadata: { promptTokenCount: irr.usage.in || 0, candidatesTokenCount: irr.usage.out || 0, totalTokenCount: (irr.usage.in || 0) + (irr.usage.out || 0) },
  };
}

/* ================================================================
   STREAMING converters (engine SSE → IR events)
   IR events: {t:'text',v} {t:'tool_start',idx,id,name} {t:'tool_delta',idx,v}
              {t:'finish',reason} {t:'usage',in,out} {t:'done'}
   ================================================================ */
function openaiChunkToIREvents(obj, st) {
  const evs = [];
  const ch = (obj.choices && obj.choices[0]) || {};
  const d = ch.delta || {};
  if (d.content) evs.push({ t: 'text', v: d.content });
  for (const tc of d.tool_calls || []) {
    const idx = tc.index || 0;
    if (tc.id && !st.openaiTools.has(idx)) { st.openaiTools.set(idx, true); evs.push({ t: 'tool_start', idx, id: tc.id, name: tc.function && tc.function.name }); }
    if (tc.function && tc.function.arguments) evs.push({ t: 'tool_delta', idx, v: tc.function.arguments });
  }
  if (ch.finish_reason) evs.push({ t: 'finish', reason: ch.finish_reason });
  if (obj.usage) evs.push({ t: 'usage', in: obj.usage.prompt_tokens || 0, out: obj.usage.completion_tokens || 0 });
  return evs;
}
function anthropicEventToIREvents(obj, st) {
  const evs = [];
  switch (obj.type) {
    case 'message_start': {
      const u = (obj.message && obj.message.usage) || {};
      evs.push({ t: 'usage', in: u.input_tokens || 0, out: 0 });
      break;
    }
    case 'content_block_start': {
      const b = obj.content_block || {};
      if (b.type === 'tool_use') { st.anthToolIdx = (st.anthToolIdx == null ? -1 : st.anthToolIdx) + 1; evs.push({ t: 'tool_start', idx: st.anthToolIdx, id: b.id, name: b.name }); }
      break;
    }
    case 'content_block_delta': {
      const d = obj.delta || {};
      if (d.type === 'text_delta' && d.text) evs.push({ t: 'text', v: d.text });
      else if (d.type === 'input_json_delta' && d.partial_json) evs.push({ t: 'tool_delta', idx: st.anthToolIdx || 0, v: d.partial_json });
      break;
    }
    case 'message_delta': {
      const d = obj.delta || {};
      const u = obj.usage || {};
      if (d.stop_reason) evs.push({ t: 'finish', reason: d.stop_reason === 'tool_use' ? 'tool_calls' : d.stop_reason === 'max_tokens' ? 'length' : 'stop' });
      if (u.output_tokens) evs.push({ t: 'usage', in: 0, out: u.output_tokens });
      break;
    }
    case 'message_stop': evs.push({ t: 'done' }); break;
  }
  return evs;
}
function geminiChunkToIREvents(obj, st) {
  const evs = [];
  const cand = (obj.candidates && obj.candidates[0]) || {};
  for (const p of (cand.content && cand.content.parts) || []) {
    if (p.text != null) evs.push({ t: 'text', v: p.text });
    else if (p.functionCall) {
      st.gToolIdx = (st.gToolIdx == null ? -1 : st.gToolIdx) + 1;
      const idx = st.gToolIdx;
      evs.push({ t: 'tool_start', idx, id: 'call_' + (p.functionCall.name || 'fn') + '_' + idx, name: p.functionCall.name });
      evs.push({ t: 'tool_delta', idx, v: JSON.stringify(p.functionCall.args || {}) });
    }
  }
  if (cand.finishReason) evs.push({ t: 'finish', reason: cand.finishReason === 'MAX_TOKENS' ? 'length' : 'stop' });
  if (obj.usageMetadata) {
    const u = obj.usageMetadata;
    evs.push({ t: 'usage', in: u.promptTokenCount || 0, out: u.candidatesTokenCount || u.totalTokenCount || 0 });
  }
  return evs;
}

/* which SSE line → IR events, per engine */
function engineSSEToIREvents(engine, dataStr, st) {
  let obj = null;
  try { obj = JSON.parse(dataStr); } catch { return []; }
  if (engine === 'openai') return openaiChunkToIREvents(obj, st);
  if (engine === 'anthropic') return anthropicEventToIREvents(obj, st);
  if (engine === 'gemini') return geminiChunkToIREvents(obj, st);
  return [];
}

/* ---------- IR events → engine SSE lines ---------- */
function openaiChunk(model, delta, finish, st) {
  if (!st.oid) st.oid = 'chatcmpl-' + randomHex(12);
  const chunk = { id: st.oid, object: 'chat.completion.chunk', created: Math.floor(nowMs() / 1000), model: model, choices: [{ index: 0, delta, finish_reason: finish || null }] };
  return sseLine(chunk);
}
function IREventsToOpenaiSSE(evs, model, st, includeUsage) {
  let out = '';
  for (const ev of evs) {
    if (ev.t === 'text') { if (!st.openaiSentRole) { out += openaiChunk(model, { role: 'assistant', content: ev.v }, null, st); st.openaiSentRole = true; } else out += openaiChunk(model, { content: ev.v }, null, st); }
    else if (ev.t === 'tool_start') {
      const delta = { tool_calls: [{ index: ev.idx, id: ev.id, type: 'function', function: { name: ev.name, arguments: '' } }] };
      if (!st.openaiSentRole) { delta.role = 'assistant'; st.openaiSentRole = true; }
      out += openaiChunk(model, delta, null, st);
    }
    else if (ev.t === 'tool_delta') out += openaiChunk(model, { tool_calls: [{ index: ev.idx, function: { arguments: ev.v } }] }, null, st);
    else if (ev.t === 'usage') { st.usageIn = ev.in; st.usageOut = ev.out; }
    else if (ev.t === 'finish') st.finish = ev.reason;
    else if (ev.t === 'done') { /* handled at end */ }
  }
  return out;
}
function openaiSSEFinish(model, st, includeUsage) {
  let out = openaiChunk(model, {}, st.finish || 'stop', st);
  if (includeUsage) {
    out += sseLine({ id: st.oid || ('chatcmpl-' + randomHex(12)), object: 'chat.completion.chunk', created: Math.floor(nowMs() / 1000), model, choices: [], usage: { prompt_tokens: st.usageIn || 0, completion_tokens: st.usageOut || 0, total_tokens: (st.usageIn || 0) + (st.usageOut || 0) } });
  }
  out += 'data: [DONE]\n\n';
  return out;
}

function IREventsToAnthropicSSE(evs, model, st) {
  let out = '';
  for (const ev of evs) {
    if (ev.t === 'text') {
      if (!st.anthStarted) {
        out += sseLine({ type: 'message_start', message: { id: 'msg_' + randomHex(12), type: 'message', role: 'assistant', model, content: [], stop_reason: null, usage: { input_tokens: 0, output_tokens: 0 } } });
        st.anthStarted = true;
        st.anthBlock = -1;
      }
      if (!st.anthTextOpen) { st.anthBlock += 1; out += sseLine({ type: 'content_block_start', index: st.anthBlock, content_block: { type: 'text', text: '' } }); st.anthTextOpen = true; }
      out += sseLine({ type: 'content_block_delta', index: st.anthBlock, delta: { type: 'text_delta', text: ev.v } });
    }
    else if (ev.t === 'tool_start') {
      if (!st.anthStarted) {
        out += sseLine({ type: 'message_start', message: { id: 'msg_' + randomHex(12), type: 'message', role: 'assistant', model, content: [], stop_reason: null, usage: { input_tokens: 0, output_tokens: 0 } } });
        st.anthStarted = true; st.anthBlock = -1;
      }
      if (st.anthTextOpen) { out += sseLine({ type: 'content_block_stop', index: st.anthBlock }); st.anthTextOpen = false; }
      st.anthBlock += 1;
      out += sseLine({ type: 'content_block_start', index: st.anthBlock, content_block: { type: 'tool_use', id: ev.id, name: ev.name, input: {} } });
      st.anthToolIdx = ev.idx;
    }
    else if (ev.t === 'tool_delta') out += sseLine({ type: 'content_block_delta', index: st.anthBlock, delta: { type: 'input_json_delta', partial_json: ev.v } });
    else if (ev.t === 'usage') { st.usageIn = ev.in; st.usageOut = ev.out; }
    else if (ev.t === 'finish') st.finish = ev.reason;
  }
  return out;
}
function anthropicSSEFinish(st) {
  let out = '';
  if (st.anthTextOpen || st.anthBlock >= 0) out += sseLine({ type: 'content_block_stop', index: Math.max(0, st.anthBlock || 0) });
  out += sseLine({ type: 'message_delta', delta: { stop_reason: st.finish === 'tool_calls' ? 'tool_use' : st.finish === 'length' ? 'max_tokens' : 'end_turn', stop_sequence: null }, usage: { output_tokens: st.usageOut || 0 } });
  out += sseLine({ type: 'message_stop' });
  return out;
}

function IREventsToGeminiSSE(evs, model, st) {
  let out = '';
  for (const ev of evs) {
    if (ev.t === 'text') out += sseLine({ candidates: [{ content: { role: 'model', parts: [{ text: ev.v }] }, index: 0 }] });
    else if (ev.t === 'tool_start') { st.gCalls = st.gCalls || []; st.gCalls[ev.idx] = { name: ev.name, args: '' }; }
    else if (ev.t === 'tool_delta' && st.gCalls) { st.gCalls[ev.idx].args += ev.v; }
    else if (ev.t === 'usage') { st.usageIn = ev.in; st.usageOut = ev.out; }
    else if (ev.t === 'finish') st.finish = ev.reason;
  }
  return out;
}
function geminiSSEFinish(model, st) {
  let out = '';
  if (st.gCalls) {
    for (const c of st.gCalls) {
      if (!c) continue;
      let args = {};
      try { args = JSON.parse(c.args || '{}'); } catch { args = {}; }
      out += sseLine({ candidates: [{ content: { role: 'model', parts: [{ functionCall: { name: c.name, args } }] }, index: 0 }] });
    }
  }
  const finishReason = st.finish === 'length' ? 'MAX_TOKENS' : 'STOP';
  out += sseLine({ candidates: [{ content: { role: 'model', parts: [{ text: '' }] }, finishReason, index: 0 }], usageMetadata: { promptTokenCount: st.usageIn || 0, candidatesTokenCount: st.usageOut || 0, totalTokenCount: (st.usageIn || 0) + (st.usageOut || 0) } });
  return out;
}

/* ================================================================
   Embeddings conversion
   ================================================================ */
function geminiEmbedBody(irModel, body) {
  /* OpenAI {model, input: string|string[]|array-of-number[][], encoding_format} → Gemini batchEmbedContents */
  const inputs = Array.isArray(body.input) ? body.input : [body.input];
  const requests = inputs.map(x => ({
    model: `models/${irModel}`,
    content: { parts: typeof x === 'string' ? [{ text: x }] : (Array.isArray(x) ? [{ text: x.map(String).join(' ') }] : [{ text: String(x) }]) },
  }));
  return { requests };
}
function geminiEmbedToOpenai(j, model) {
  const data = (j.embeddings || []).map((e, i) => ({
    object: 'embedding', index: i,
    embedding: (e.values || e.value || []),
  }));
  return { object: 'list', data, model, usage: { prompt_tokens: 0, total_tokens: 0 } };
}

/* ================================================================
   Cloudflare Workers AI conversion (binding `AI`, no key needed)
   Chat models accept OpenAI-style {messages:[{role,content}]} and
   return {response:"…"} (some builds wrap in {result:{…}}) —
   streaming emits SSE chunks {"response":"…"}.
   ================================================================ */
function irToWorkersBody(ir) {
  const msgs = [];
  if (ir.system) msgs.push({ role: 'system', content: ir.system });
  for (const m of ir.messages || []) {
    if (m.role === 'tool') continue; /* tool roles not supported — dropped */
    const text = (m.parts || []).filter(p => p.t === 'text').map(p => p.text || '').join('\n');
    const role = m.role === 'assistant' ? 'assistant' : 'user';
    const last = msgs[msgs.length - 1];
    if (last && last.role === role) last.content += '\n' + text;
    else msgs.push({ role, content: text });
  }
  if (!msgs.length) msgs.push({ role: 'user', content: '' });
  const body = { messages: msgs };
  if (ir.maxTokens != null) body.max_tokens = ir.maxTokens;
  if (ir.temperature != null) body.temperature = ir.temperature;
  if (ir.stream) body.stream = true;
  return body;
}
function workersRespToIRR(j) {
  const r = j && j.result != null ? j.result : j;
  const text = String((r && (r.response ?? r.text)) ?? '');
  const u = (r && r.usage) || {};
  return {
    text,
    finish: 'stop',
    toolCalls: [],
    usage: { in: u.prompt_tokens || u.input_tokens || 0, out: u.completion_tokens || u.output_tokens || 0 },
  };
}
/* SSE chunk {"response":"…"} / {result:{response:"…"}} → IR events */
function workersChunkToIREvents(obj, st) {
  const evs = [];
  const r = obj && obj.result != null ? obj.result : obj;
  if (r && typeof r.response === 'string') {
    if (r.response) evs.push({ t: 'text', v: r.response });
  } else if (r && typeof r.text === 'string') {
    if (r.text) evs.push({ t: 'text', v: r.text });
  }
  const u = (r && r.usage) || {};
  if (u && (u.prompt_tokens || u.input_tokens || u.completion_tokens || u.output_tokens)) {
    evs.push({ t: 'usage', in: u.prompt_tokens || u.input_tokens || 0, out: u.completion_tokens || u.output_tokens || 0 });
  }
  return evs;
}


/* ================================================================
   Proxy engine — smart routing, load balancing, failover, streaming
   ================================================================ */

const RETRYABLE_STATUS = new Set([400, 401, 402, 403, 404, 408, 409, 429, 500, 502, 503, 504, 529]);
const ENGINE_TYPES = new Set(['openai', 'anthropic', 'gemini', 'workers']);

/* ---------- URL building ---------- */
/* Clean a user-entered Base URL: trim, drop trailing slashes and strip
   pasted endpoint tails (…/chat/completions, …/models/{m}:generateContent …)
   so only the host/prefix part remains. */
function normalizeBase(raw) {
  let b = String(raw || '').trim().replace(/\/+$/, '');
  b = b.replace(/\/(v1\/chat\/completions|chat\/completions|completions|embeddings|messages|responses|models|images\/generations|audio\/speech|audio\/transcriptions|audio\/translations)$/i, '');
  b = b.replace(/:generatecontent$|:streamgeneratecontent$|:embedcontent$|:batchembedcontents$|:counttokens$/i, '');
  b = b.replace(/\/models\/[^\/]+$/i, '');
  return b;
}
function joinBase(base, path) {
  const b = normalizeBase(base);
  /* base already ends with the version segment → don't append it twice */
  for (const v of ['/v1', '/v1beta', '/v2']) {
    if (b.endsWith(v) && path.startsWith(v + '/')) return b + path.slice(v.length);
  }
  return b + path;
}
function upstreamUrl(engine, base, kind, model) {
  if (engine === 'anthropic') {
    const b = normalizeBase(base);
    const msgPath = b.endsWith('/v1') ? '/messages' : '/v1/messages';
    return b + msgPath;
  }
  if (engine === 'gemini') {
    const b = normalizeBase(base);
    const pre = b.endsWith('/v1beta') ? '' : '/v1beta';
    if (kind === 'generate') return `${b}${pre}/models/${encodeURIComponent(model)}:generateContent`;
    if (kind === 'generateStream') return `${b}${pre}/models/${encodeURIComponent(model)}:streamGenerateContent?alt=sse`;
    if (kind === 'embed') return `${b}${pre}/models/${encodeURIComponent(model)}:embedContent`;
    if (kind === 'batchEmbed') return `${b}${pre}/models/${encodeURIComponent(model)}:batchEmbedContents`;
    if (kind === 'models') return `${b}${pre}/models`;
    return `${b}${pre}/models/${encodeURIComponent(model)}:generateContent`;
  }
  /* openai-compatible */
  switch (kind) {
    case 'chat': return joinBase(base, '/v1/chat/completions');
    case 'completions': return joinBase(base, '/v1/completions');
    case 'embeddings': return joinBase(base, '/v1/embeddings');
    case 'images': return joinBase(base, '/v1/images/generations');
    case 'images_edits': return joinBase(base, '/v1/images/edits');
    case 'speech': return joinBase(base, '/v1/audio/speech');
    case 'transcriptions': return joinBase(base, '/v1/audio/transcriptions');
    case 'translations': return joinBase(base, '/v1/audio/translations');
    case 'responses': return joinBase(base, '/v1/responses');
    case 'models': return joinBase(base, '/v1/models');
    default: return joinBase(base, '/v1/chat/completions');
  }
}
function upstreamHeaders(engine, key) {
  const h = { 'Content-Type': 'application/json' };
  if (engine === 'anthropic') {
    h['x-api-key'] = key;
    h['anthropic-version'] = '2023-06-26';
  } else if (engine === 'gemini') {
    h['x-goog-api-key'] = key;
  } else {
    h['Authorization'] = 'Bearer ' + key;
  }
  return h;
}

/* ---------- model resolution & candidate plan ---------- */
function servedModelsOf(p) {
  const set = new Set(p.models || []);
  for (const k of Object.keys(p.modelMapping || {})) set.add(k);
  return set;
}

/* Smart score for auto-switching to the best provider:
   priority + recent success rate − latency penalty. Providers with a
   recent error window start negative; healthy fast channels win. */
function providerScore(p) {
  let s = (p.priority || 0) * 12 + ((p.weight || 10) / 100) * 6;
  const errRate = providerErrorRate(p.id);
  s -= errRate * 60;                       /* up to −60 for all-fail window */
  if (p.status === 'invalid') s -= 25;
  else if (p.status === 'warn') s -= 8;
  else if (p.status === 'valid') s += 4;
  if (p.latencyMs) s -= Math.min(20, p.latencyMs / 400); /* −0.25 per 100ms, capped */
  /* the best key's health also counts */
  const keys = (p.keys || []).filter(k => k.enabled !== false && k.value);
  const best = keys.reduce((a, k) => (k.status === 'invalid' ? a : (a == null || (k.failCount || 0) < (a.failCount || 0) ? k : a)), null);
  if (best) { s -= (best.failCount || 0) * 5; if (best.lastLatency) s -= Math.min(10, best.lastLatency / 500); }
  else if (keys.length) s -= 30;           /* only invalid keys left */
  return s;
}

function resolveCandidates(providers, model) {
  const withPrio = [];
  for (const p of providers) {
    if (!p.enabled) continue;
    const activeKeys = (p.keys || []).filter(k => k.enabled !== false && k.value);
    if (!activeKeys.length) continue;
    let upstream = null;
    if (p.modelMapping && p.modelMapping[model]) upstream = p.modelMapping[model];
    else if ((p.models || []).includes(model)) upstream = model;
    if (upstream) withPrio.push({ provider: p, upstreamModel: upstream });
  }

  /* smart mode: global ranking by score — the gateway switches to the
     best provider/key by itself (failover still applies afterwards) */
  if (MEM._routingMode === 'smart') {
    return [...withPrio].sort((a, b) => providerScore(b.provider) - providerScore(a.provider));
  }

  /* weighted mode: group by priority (desc), weighted shuffle inside each group */
  const byPrio = new Map();
  for (const c of withPrio) {
    const pr = c.provider.priority || 0;
    if (!byPrio.has(pr)) byPrio.set(pr, []);
    byPrio.get(pr).push(c);
  }
  const out = [];
  for (const pr of [...byPrio.keys()].sort((a, b) => b - a)) {
    const group = byPrio.get(pr);
    const pool = [...group];
    while (pool.length) {
      const total = pool.reduce((a, x) => a + (x.provider.weight || 10), 0);
      let r = Math.random() * total, idx = 0;
      for (let i = 0; i < pool.length; i++) { r -= (pool[i].provider.weight || 10); if (r <= 0) { idx = i; break; } }
      out.push(pool.splice(idx, 1)[0]);
    }
  }
  return out;
}

/* order a provider's keys best-first: rotation + cooldown + failure history */
function pickKeyOrder(p) {
  const keys = (p.keys || []).filter(k => k.enabled !== false && k.value);
  if (!keys.length) return [];
  const rr = MEM.rr.get(p.id) || 0;
  MEM.rr.set(p.id, rr + 1);
  const now = nowMs();
  const rotated = [];
  for (let i = 0; i < keys.length; i++) rotated.push(keys[(rr + i) % keys.length]);
  return rotated.sort((a, b) => {
    /* 1) not cooling > cooling */
    const ca = (a.coolUntil || 0) > now ? 1 : 0, cb = (b.coolUntil || 0) > now ? 1 : 0;
    if (ca !== cb) return ca - cb;
    /* 2) status: valid > warn/unknown > invalid */
    const sa = a.status === 'valid' ? 0 : a.status === 'invalid' ? 2 : 1;
    const sb = b.status === 'valid' ? 0 : b.status === 'invalid' ? 2 : 1;
    if (sa !== sb) return sa - sb;
    /* 3) fewer failures first */
    if ((a.failCount || 0) !== (b.failCount || 0)) return (a.failCount || 0) - (b.failCount || 0);
    /* 4) faster key first */
    const la = a.lastLatency || 1e9, lb = b.lastLatency || 1e9;
    return la - lb;
  });
}

async function buildAttemptPlan(env, model, maxAttempts) {
  const providers = await listProviders(env);
  MEM._routingMode = (await getSiteSettings(env)).routingMode || 'smart';
  const cands = resolveCandidates(providers, model);
  const plan = [];
  for (const c of cands) {
    const order = pickKeyOrder(c.provider);
    const keys = order.filter(k => (k.coolUntil || 0) <= nowMs() && k.status !== 'invalid');
    const list = keys.length ? keys : order.filter(k => k.status !== 'invalid');
    const bestEffort = list.length ? list : order; /* if all keys are cooling/invalid, still try best effort */
    for (let i = 0; i < Math.min(2, bestEffort.length); i++) {
      plan.push({ provider: c.provider, upstreamModel: c.upstreamModel, key: bestEffort[i] });
      if (plan.length >= maxAttempts) return plan;
    }
    if (plan.length >= maxAttempts) return plan;
  }
  return plan;
}

/* mark upstream key failure / success (async, best-effort) */
async function markKeyResult(env, providerId, keyId, ok, latencyMs) {
  recordProviderOutcome(providerId, ok);
  try {
    const site = await getSiteSettings(env);
    const coolMs = clampInt(site.cooldownMinutes, 1, 1440, 1) * 60 * 1000;
    const threshold = clampInt(site.failThreshold, 1, 20, 3);
    const p = await getProvider(env, providerId);
    if (!p) return;
    const k = p.keys.find(x => x.id === keyId);
    if (!k) return;
    if (ok) {
      k.failCount = 0; k.status = 'valid'; k.lastLatency = latencyMs ?? k.lastLatency;
    } else {
      k.failCount = (k.failCount || 0) + 1;
      if (k.failCount >= threshold) { k.status = 'invalid'; }
      else { k.status = 'warn'; k.coolUntil = nowMs() + coolMs; }
    }
    const st = ok ? 'valid' : (k.status === 'invalid' ? 'invalid' : 'warn');
    await upsertProvider(env, { ...p, status: st, latencyMs: ok ? (latencyMs ?? p.latencyMs) : p.latencyMs, testedAt: nowISO(), updatedAt: nowISO() });
  } catch { /* best effort */ }
}

/* ---------- upstream call ----------
   One silent retry on network-level errors (connection resets are the
   most common transient failure) before the attempt is given up. */
async function callUpstream(url, headers, body, timeoutMs) {
  const attemptOnce = async () => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), Math.max(5000, timeoutMs || 120000));
    try {
      const init = { method: 'POST', headers, signal: ctrl.signal };
      if (body !== undefined && body !== null) init.body = typeof body === 'string' ? body : JSON.stringify(body);
      const res = await fetch(url, init);
      clearTimeout(timer);
      return { ok: true, res };
    } catch (e) {
      clearTimeout(timer);
      return { ok: false, error: String((e && e.message) || e) };
    }
  };
  const first = await attemptOnce();
  if (first.ok) return first;
  await new Promise(r => setTimeout(r, 220));
  return attemptOnce();
}

/* call the Cloudflare Workers AI binding (`AI`) — no key, runs in the same Worker */
async function callWorkersAI(env, model, body, timeoutMs) {
  if (!env || !env.AI || typeof env.AI.run !== 'function') {
    return { ok: false, error: 'AI binding missing — add an "AI" binding to this Worker (Cloudflare dashboard → Settings → Bindings).' };
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), Math.max(5000, timeoutMs || 120000));
  try {
    const res = await env.AI.run(model, body, { signal: ctrl.signal });
    clearTimeout(timer);
    return { ok: true, res };
  } catch (e) {
    clearTimeout(timer);
    return { ok: false, error: String((e && e.message) || e) };
  }
}

/* ---------- usage logging ---------- */
async function logRequest(env, apiKey, model, attempt, usage, cost, latencyMs, statusCode, ok, stream, errorText, request, smartRoute) {
  try {
    const entry = {
      keyId: apiKey.id, keyName: apiKey.name,
      providerId: attempt ? attempt.provider.id : '', providerName: attempt ? attempt.provider.name : '',
      model, channelType: attempt ? attempt.provider.type : '',
      inputTokens: usage.in, outputTokens: usage.out, cost, latencyMs,
      statusCode, ok, stream, error: errorText || '', smartRoute: smartRoute || '',
      ip: clientIp(request), ua: request.headers.get('User-Agent') || '',
    };
    await writeLogEntry(env, entry);
    await bumpDailyUsage(env, { keyId: apiKey.id, model, providerId: entry.providerId, ok, inputTokens: usage.in, outputTokens: usage.out, cost });
    await bumpKeyUsage(env, apiKey.id, cost, usage.in, usage.out);
  } catch { /* accounting must not break the response */ }
}

/* ---------- v2.1 model intelligence ----------
   Analyzes what the request actually needs and, when the requested
   model cannot serve it, swaps to the best model that can — entirely
   in-memory (the routing index is cached), so the decision itself adds
   well under a millisecond to the request. */
function smartHeaders(swap) {
  if (!swap) return {};
  return {
    'X-API-Panel-Swap': swap.from + ' -> ' + swap.to,
    'X-API-Panel-Swap-Reason': swap.reasons.join(','),
  };
}
async function applyChatSmartRouting(env, body, ingest, requestedModel, apiKey) {
  const site = await getSiteSettings(env);
  if (site.smartRouting === false) return { model: requestedModel, swap: null, headers: {} };
  const analysis = analyzeChatBody(body, ingest);
  if (!analysis.needs.length) return { model: requestedModel, swap: null, headers: {} };
  const providers = await listProviders(env);
  const alt = smartSwapModel(providers, requestedModel, analysis.needs, apiKey);
  if (!alt) {
    if (site.smartRouteStrict === true) {
      return {
        error: true,
        status: 400,
        message: `This request needs capabilities (${analysis.needs.join(', ')}) that model "${requestedModel}" does not support, and no other enabled model on this gateway supports them either.`,
        code: 'model_capability_mismatch',
      };
    }
    return { model: requestedModel, swap: null, headers: {} }; /* best-effort forward */
  }
  const swap = { from: requestedModel, to: alt.model, reasons: analysis.needs, note: swapNote(requestedModel, alt.model, analysis.needs) };
  return { model: alt.model, swap, headers: smartHeaders(swap) };
}
/* endpoint-capability swap (embeddings / images / speech …) */
async function applyEndpointSmartRouting(env, kind, requestedModel, apiKey) {
  const cap = capForEndpoint(kind);
  if (!cap) return { model: requestedModel, swap: null, headers: {} };
  const site = await getSiteSettings(env);
  if (site.smartRouting === false) return { model: requestedModel, swap: null, headers: {} };
  if (detectModelCaps(requestedModel).includes(cap)) return { model: requestedModel, swap: null, headers: {} };
  const providers = await listProviders(env);
  const alt = smartSwapModel(providers, requestedModel, [cap], apiKey);
  if (!alt) {
    if (site.smartRouteStrict === true) {
      return {
        error: true,
        status: 400,
        message: `Endpoint "${kind}" needs a "${cap}" model, but "${requestedModel}" is not one and no alternative is available.`,
        code: 'model_capability_mismatch',
      };
    }
    return { model: requestedModel, swap: null, headers: {} };
  }
  const swap = { from: requestedModel, to: alt.model, reasons: [cap], note: swapNote(requestedModel, alt.model, [cap]) };
  return { model: alt.model, swap, headers: smartHeaders(swap) };
}

const body0 = o => (o && o.body) || null;

/* ================================================================
   Main chat-like handler
   ingest: 'openai' | 'anthropic' | 'gemini'
   ================================================================ */
async function proxyChat(request, env, ctx, opts) {
  const { ingest, apiKey } = opts;
  const started = nowMs();
  const site = await getSiteSettings(env);
  const maxAttempts = clampInt(site.maxAttempts, 1, 6, 3);
  const timeoutMs = clampInt(site.upstreamTimeoutMs, 5000, 600000, 120000);

  const requestedModel = String(opts.model || (body0(opts) && opts.body.model) || '');
  if (!requestedModel) return apiError(400, 'Missing "model" in request.', 'invalid_request_error');

  /* ---- smart model engagement: match the model to what the request
     actually needs (vision / audio / web-search …) before routing ---- */
  let model = requestedModel;
  let swap = null;
  if (site.smartRouting !== false) {
    const analysis = analyzeChatBody(opts.body, ingest);
    if (analysis.needs.length && !analysis.needs.every(c => detectModelCaps(requestedModel).includes(c))) {
      const providers = await listProviders(env);
      const alt = smartSwapModel(providers, requestedModel, analysis.needs, apiKey);
      if (alt) {
        swap = { from: requestedModel, to: alt.model, reasons: analysis.needs, note: swapNote(requestedModel, alt.model, analysis.needs) };
        model = alt.model;
        opts = { ...opts, body: { ...opts.body, model } };
      } else if (site.smartRouteStrict === true) {
        return apiError(400, `This request needs capabilities (${analysis.needs.join(', ')}) that model "${requestedModel}" does not support, and no other enabled model on this gateway supports them either.`, 'model_capability_mismatch');
      }
    }
  }
  const swapHdrs = swap ? smartHeaders(swap) : {};
  const body = opts.body;
  const smartNote = swap ? swap.note : '';

  const plan = await buildAttemptPlan(env, String(model), maxAttempts);
  if (!plan.length) {
    return apiError(404, `No enabled provider serves model "${model}". Add it to a provider in the admin panel.`, 'model_not_found');
  }

  const overrides = await getPricingOverrides(env);
  const isStream = !!(body && body.stream);

  let lastError = null, lastStatus = 502, lastUrl = null;

  for (const attempt of plan) {
    const engine = ENGINE_TYPES.has(attempt.provider.type) ? attempt.provider.type : 'openai';

    /* ============ Cloudflare Workers AI (AI binding — no key) ============ */
    if (engine === 'workers') {
      const ir = ingest === 'anthropic' ? anthropicReqToIR(body) : ingest === 'gemini' ? geminiReqToIR(body) : openaiReqToIR(body);
      ir.model = attempt.upstreamModel;
      const upBody = irToWorkersBody(ir);
      const t0 = nowMs();
      const r = await callWorkersAI(env, attempt.upstreamModel, upBody, timeoutMs);
      if (!r.ok) {
        lastError = 'workers-ai error: ' + r.error; lastStatus = 502; lastUrl = 'AI binding: ' + attempt.upstreamModel;
        ctx.waitUntil(markKeyResult(env, attempt.provider.id, attempt.key.id, false, null));
        continue;
      }
      const latency = nowMs() - t0;
      ctx.waitUntil(markKeyResult(env, attempt.provider.id, attempt.key.id, true, latency));
      const logAtEnd = async (usage, ok, statusCode, errorText, streamed) => {
        const finalUsage = { in: usage.in || estimateRequestTokens(body && body.messages), out: usage.out || 0 };
        const cost = computeCost(String(model), finalUsage.in, finalUsage.out, overrides);
        ctx.waitUntil(logRequest(env, apiKey, String(model), attempt, finalUsage, cost, nowMs() - started, statusCode, ok, streamed, errorText, request, smartNote));
      };
      if (!isStream) {
        const irr = workersRespToIRR(r.res);
        let respObj;
        if (ingest === 'openai') respObj = irrToOpenaiResp(irr, model);
        else if (ingest === 'anthropic') respObj = irrToAnthropicResp(irr, model);
        else respObj = irrToGeminiResp(irr, model);
        await logAtEnd(irr.usage, true, 200, '', false);
        return new Response(JSON.stringify(respObj), { status: 200, headers: withCors({ 'Content-Type': 'application/json', ...swapHdrs }) });
      }
      /* streaming: binding returns a ReadableStream of SSE chunks */
      return workersStreamResponse(env, ctx, r.res, ingest, String(model), attempt, apiKey, logAtEnd, timeoutMs, swapHdrs);
    }

    const passthrough = (engine === 'openai' && ingest === 'openai') || (engine === 'anthropic' && ingest === 'anthropic') || (engine === 'gemini' && ingest === 'gemini');

    /* build upstream body */
    let upBody, urlKind;
    if (engine === 'gemini') {
      urlKind = isStream ? 'generateStream' : 'generate';
      if (passthrough) {
        upBody = { ...body }; /* gemini native: model lives in the URL */
      } else {
        const ir = ingest === 'openai' ? openaiReqToIR(body) : anthropicReqToIR(body);
        ir.model = attempt.upstreamModel;
        upBody = irToGeminiBody(ir);
      }
    } else if (engine === 'anthropic') {
      urlKind = 'messages';
      if (passthrough) { upBody = attempt.upstreamModel === model ? body : { ...body, model: attempt.upstreamModel }; }
      else {
        const ir = ingest === 'gemini' ? geminiReqToIR(body) : openaiReqToIR(body);
        ir.model = attempt.upstreamModel;
        upBody = irToAnthropicBody(ir);
      }
    } else {
      urlKind = 'chat';
      if (passthrough) { upBody = attempt.upstreamModel === model ? body : { ...body, model: attempt.upstreamModel }; }
      else {
        const ir = ingest === 'anthropic' ? anthropicReqToIR(body) : geminiReqToIR(body);
        ir.model = attempt.upstreamModel;
        upBody = irToOpenaiBody(ir);
      }
    }

    let url;
    if (engine === 'gemini') {
      url = upstreamUrl('gemini', attempt.provider.baseUrl, urlKind, attempt.upstreamModel);
    } else if (engine === 'anthropic') {
      url = upstreamUrl('anthropic', attempt.provider.baseUrl, 'messages');
    } else {
      url = upstreamUrl('openai', attempt.provider.baseUrl, 'chat');
    }
    const headers = upstreamHeaders(engine, attempt.key.value);
    lastUrl = url;

    const t0 = nowMs();
    const r = await callUpstream(url, headers, upBody, timeoutMs);
    if (!r.ok) {
      lastError = `upstream network error: ${r.error}`; lastStatus = 502;
      ctx.waitUntil(markKeyResult(env, attempt.provider.id, attempt.key.id, false, null));
      continue;
    }
    const upstream = r.res;
    const latency = nowMs() - t0;

    if (!upstream.ok) {
      const errText = await upstream.text().catch(() => '');
      lastStatus = upstream.status;
      lastError = errText.slice(0, 2000) || `upstream ${upstream.status}`;
      ctx.waitUntil(markKeyResult(env, attempt.provider.id, attempt.key.id, false, null));
      if (RETRYABLE_STATUS.has(upstream.status)) continue;
      /* non-retryable: pass error through */
      ctx.waitUntil(logRequest(env, apiKey, String(model), attempt, { in: 0, out: 0 }, 0, latency, upstream.status, false, isStream, lastError, request, smartNote));
      return errorPassThrough(upstream.status, lastError, engine, upstream.headers.get('Content-Type'), url);
    }

    /* success */
    ctx.waitUntil(markKeyResult(env, attempt.provider.id, attempt.key.id, true, latency));

    const logAtEnd = async (usage, ok, statusCode, errorText, streamed) => {
      const finalUsage = {
        in: usage.in || estimateRequestTokens(body && body.messages),
        out: usage.out || 0,
      };
      const cost = computeCost(String(model), finalUsage.in, finalUsage.out, overrides);
      ctx.waitUntil(logRequest(env, apiKey, String(model), attempt, finalUsage, cost, nowMs() - started, statusCode, ok, streamed, errorText, request, smartNote));
    };

    if (!isStream) {
      const text = await upstream.text();
      /* HTML guard: some misconfigured Base URLs return a web page with
         HTTP 200 — treat it as a channel failure and fail over instead of
         forwarding a broken payload to the client. */
      if (/^\s*<(!doctype|html|head|body)/i.test(text)) {
        lastError = 'upstream returned an HTML page instead of JSON (wrong Base URL?)';
        lastStatus = 502;
        ctx.waitUntil(markKeyResult(env, attempt.provider.id, attempt.key.id, false, null));
        continue;
      }
      let outText = text, outHeaders = { 'Content-Type': upstream.headers.get('Content-Type') || 'application/json' };
      let usage = { in: 0, out: 0 };
      let parsed = null;
      try { parsed = JSON.parse(text); } catch { parsed = null; }

      if (parsed) {
        let irr = null;
        if (engine === 'openai') irr = openaiRespToIRR(parsed);
        else if (engine === 'anthropic') irr = anthropicRespToIRR(parsed);
        else if (engine === 'gemini') irr = geminiRespToIRR(parsed);
        usage = { in: irr ? irr.usage.in : 0, out: irr ? irr.usage.out : 0 };

        if (passthrough && engine === 'openai') {
          outText = text; outHeaders = { 'Content-Type': 'application/json' };
        } else {
          let respObj;
          if (ingest === 'openai') respObj = irrToOpenaiResp(irr, model);
          else if (ingest === 'anthropic') respObj = irrToAnthropicResp(irr, model);
          else respObj = irrToGeminiResp(irr, model);
          outText = JSON.stringify(respObj);
          outHeaders = { 'Content-Type': 'application/json' };
        }
      }
      await logAtEnd(usage, true, 200, '', false);
      return new Response(outText, { status: 200, headers: withCors({ ...outHeaders, ...swapHdrs }) });
    }

    /* -------- streaming -------- */
    const streamCtx = await streamResponse(env, ctx, upstream, engine, ingest, String(model), attempt, apiKey, logAtEnd, timeoutMs, swapHdrs);
    return streamCtx;
  }

  /* all attempts failed */
  ctx.waitUntil(logRequest(env, apiKey, String(model), null, { in: 0, out: 0 }, 0, nowMs() - started, lastStatus, false, isStream, lastError, request, smartNote));
  return errorPassThrough(lastStatus, lastError || 'all upstream attempts failed', 'openai', 'application/json', lastUrl);
}

function errorPassThrough(status, errText, engine, contentType, url) {
  let bodyObj = null;
  try { bodyObj = JSON.parse(errText); } catch { bodyObj = null; }
  if (bodyObj && (bodyObj.error || bodyObj.message)) {
    return jsonResp(status, bodyObj, CORS_HEADERS);
  }
  const err = {
    message: `Upstream provider error (HTTP ${status}): ${describeUpstreamBody(errText)}`,
    type: 'upstream_error', code: status,
  };
  if (url) err.upstream_url = url;
  if (status === 404) err.hint = 'The upstream service returned 404 — check the provider Base URL and the model name in the admin panel. The exact URL that was called is in "upstream_url".';
  return jsonResp(status >= 400 && status < 600 ? status : 502, { error: err }, CORS_HEADERS);
}

/* Human-readable summary of an upstream error body: HTML pages (wrong URL)
   get a short description instead of a dumped page. */
function describeUpstreamBody(errText) {
  const raw = String(errText || '').trim();
  if (!raw) return '(empty body)';
  if (/^<!doctype|^<html|^<head|^<body|<\/html>/i.test(raw)) {
    const t = raw.match(/<title[^>]*>([\s\S]{0,160}?)<\/title>/i);
    const title = t ? t[1].replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim() : '';
    return `upstream returned an HTML page${title ? ` ("${title}")` : ''} instead of an API response — the Base URL is probably wrong or the model does not exist on this service`;
  }
  return raw.slice(0, 500);
}

/* stream pump with format conversion + usage accounting */
async function streamResponse(env, ctx, upstream, engine, ingest, model, attempt, apiKey, logAtEnd, timeoutMs, extraHeaders) {
  const { readable, writable } = new TransformStream();
  const writer = writable.getWriter();
  const tDecode = new TextDecoder();
  const passthrough = (engine === 'openai' && ingest === 'openai') || (engine === 'anthropic' && ingest === 'anthropic') || (engine === 'gemini' && ingest === 'gemini');

  const pump = async () => {
    const parser = new SSEParser();
    const st = {};
    let usage = { in: 0, out: 0 }, textAcc = '', openaiUsageRequested = false;
    let idleTimer = null;
    const armIdle = (reader) => {
      if (idleTimer) clearTimeout(idleTimer);
      idleTimer = setTimeout(() => { try { reader.cancel(); } catch { } }, Math.max(5000, timeoutMs || 120000));
    };
    try {
      const reader = upstream.body.getReader();
      armIdle(reader);
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        armIdle(reader);
        const text = tDecode.decode(value, { stream: true });
        if (passthrough) {
          await writer.write(new TextEncoder().encode(text));
          for (const data of parser.feed(text)) {
            for (const ev of engineSSEToIREvents(engine, data, st)) {
              if (ev.t === 'usage') { usage.in = usage.in || ev.in; usage.out = usage.out || ev.out; }
              if (ev.t === 'text') textAcc += ev.v;
            }
          }
        } else {
          for (const data of parser.feed(text)) {
            for (const ev of engineSSEToIREvents(engine, data, st)) {
              if (ev.t === 'usage') { usage.in = usage.in || ev.in; usage.out = usage.out || ev.out; }
              if (ev.t === 'text') textAcc += ev.v;
              let out = '';
              if (ingest === 'openai') out = IREventsToOpenaiSSE([ev], model, st, false);
              else if (ingest === 'anthropic') out = IREventsToAnthropicSSE([ev], model, st);
              else out = IREventsToGeminiSSE([ev], model, st);
              if (out) await writer.write(new TextEncoder().encode(out));
            }
          }
        }
      }
      /* flush any buffered SSE event */
      const rest = parser.flush();
      for (const data of rest) {
        for (const ev of engineSSEToIREvents(engine, data, st)) {
          if (ev.t === 'usage') { usage.in = usage.in || ev.in; usage.out = usage.out || ev.out; }
          if (ev.t === 'text') textAcc += ev.v;
          let out = '';
          if (ingest === 'openai') out = IREventsToOpenaiSSE([ev], model, st, false);
          else if (ingest === 'anthropic') out = IREventsToAnthropicSSE([ev], model, st);
          else out = IREventsToGeminiSSE([ev], model, st);
          if (out) await writer.write(new TextEncoder().encode(out));
        }
      }
      /* finish chunk in client's format (skip for pure passthrough — upstream already terminated) */
      if (!passthrough) {
        let fin = '';
        if (ingest === 'openai') fin = openaiSSEFinish(model, st, true);
        else if (ingest === 'anthropic') fin = anthropicSSEFinish(st);
        else fin = geminiSSEFinish(model, st);
        if (fin) await writer.write(new TextEncoder().encode(fin));
      }
      if (!usage.out && textAcc) usage.out = estimateTokens(textAcc);
      await writer.close();
      await logAtEnd(usage, true, 200, '', true);
    } catch (e) {
      try { await writer.close(); } catch { }
      if (!usage.out && textAcc) usage.out = estimateTokens(textAcc);
      await logAtEnd(usage, true, 200, String((e && e.message) || e).slice(0, 200), true);
    } finally {
      if (idleTimer) clearTimeout(idleTimer);
    }
  };
  const runner = pump();
  ctx.waitUntil(runner);

  return new Response(readable, {
    status: 200,
    headers: withCors({
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache',
      'X-API-Panel-Provider': attempt.provider.name,
      'X-API-Panel-Model': model,
      ...(extraHeaders || {}),
    }),
  });
}

/* Workers AI binding stream pump: binding SSE chunks → client ingest format */
async function workersStreamResponse(env, ctx, bindingStream, ingest, model, attempt, apiKey, logAtEnd, timeoutMs, extraHeaders) {
  const { readable, writable } = new TransformStream();
  const writer = writable.getWriter();
  const tDecode = new TextDecoder();
  /* the binding may hand back a ReadableStream or a Response-like object */
  const src = bindingStream && typeof bindingStream.getReader === 'function' ? bindingStream
    : (bindingStream && bindingStream.body && typeof bindingStream.body.getReader === 'function' ? bindingStream.body : null);
  const pump = async () => {
    const parser = new SSEParser();
    const st = {};
    let usage = { in: 0, out: 0 }, textAcc = '';
    let idleTimer = null;
    const armIdle = (reader) => {
      if (idleTimer) clearTimeout(idleTimer);
      idleTimer = setTimeout(() => { try { reader.cancel(); } catch { } }, Math.max(5000, timeoutMs || 120000));
    };
    try {
      if (!src) throw new Error('binding returned no stream');
      const reader = src.getReader();
      armIdle(reader);
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        armIdle(reader);
        const text = tDecode.decode(value, { stream: true });
        for (const data of parser.feed(text)) {
          let obj = null;
          try { obj = JSON.parse(data); } catch { obj = null; }
          if (!obj) continue;
          for (const ev of workersChunkToIREvents(obj, st)) {
            if (ev.t === 'usage') { usage.in = usage.in || ev.in; usage.out = usage.out || ev.out; }
            if (ev.t === 'text') textAcc += ev.v;
            let out = '';
            if (ingest === 'openai') out = IREventsToOpenaiSSE([ev], model, st, false);
            else if (ingest === 'anthropic') out = IREventsToAnthropicSSE([ev], model, st);
            else out = IREventsToGeminiSSE([ev], model, st);
            if (out) await writer.write(new TextEncoder().encode(out));
          }
        }
      }
      const rest = parser.flush();
      for (const data of rest) {
        let obj = null;
        try { obj = JSON.parse(data); } catch { obj = null; }
        if (!obj) continue;
        for (const ev of workersChunkToIREvents(obj, st)) {
          if (ev.t === 'usage') { usage.in = usage.in || ev.in; usage.out = usage.out || ev.out; }
          if (ev.t === 'text') textAcc += ev.v;
          let out = '';
          if (ingest === 'openai') out = IREventsToOpenaiSSE([ev], model, st, false);
          else if (ingest === 'anthropic') out = IREventsToAnthropicSSE([ev], model, st);
          else out = IREventsToGeminiSSE([ev], model, st);
          if (out) await writer.write(new TextEncoder().encode(out));
        }
      }
      let fin = '';
      if (ingest === 'openai') fin = openaiSSEFinish(model, st, true);
      else if (ingest === 'anthropic') fin = anthropicSSEFinish(st);
      else fin = geminiSSEFinish(model, st);
      if (fin) await writer.write(new TextEncoder().encode(fin));
      if (!usage.out && textAcc) usage.out = estimateTokens(textAcc);
      await writer.close();
      await logAtEnd(usage, true, 200, '', true);
    } catch (e) {
      try { await writer.close(); } catch { }
      if (!usage.out && textAcc) usage.out = estimateTokens(textAcc);
      await logAtEnd(usage, true, 200, String((e && e.message) || e).slice(0, 200), true);
    } finally {
      if (idleTimer) clearTimeout(idleTimer);
    }
  };
  ctx.waitUntil(pump());
  return new Response(readable, {
    status: 200,
    headers: withCors({
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache',
      'X-API-Panel-Provider': attempt.provider.name,
      'X-API-Panel-Model': model,
      ...(extraHeaders || {}),
    }),
  });
}

/* ================================================================
   Simple passthrough endpoints (openai-engine only)
   ================================================================ */
async function proxyPassthrough(request, env, ctx, opts) {
  const { kind, apiKey } = opts;
  const body = opts.body;
  const site = await getSiteSettings(env);
  const timeoutMs = clampInt(site.upstreamTimeoutMs, 5000, 600000, 120000);
  const started = nowMs();

  let model = String((body && body.model) || opts.model || '');
  if (!model && kind !== 'models') return apiError(400, 'Missing "model".', 'invalid_request_error');

  /* smart model engagement for this endpoint kind (imagegen …) */
  let swapHdrs = {}, smartNote = '';
  if (model) {
    const smart = await applyEndpointSmartRouting(env, kind, model, apiKey);
    if (smart.error) return apiError(smart.status, smart.message, smart.code);
    if (smart.swap) {
      model = smart.model;
      if (body && body.model) body.model = model;
      swapHdrs = smart.headers;
      smartNote = smart.swap.note;
    }
  }
  const plan = model ? await buildAttemptPlan(env, model, clampInt(site.maxAttempts, 1, 6, 3)) : [];
  if (model && !plan.length) return apiError(404, `No enabled provider serves model "${model}".`, 'model_not_found');

  let lastError = null, lastStatus = 502, lastUrl = null;
  for (const attempt of plan) {
    const engine = ENGINE_TYPES.has(attempt.provider.type) ? attempt.provider.type : 'openai';
    if (engine !== 'openai') { lastError = `endpoint requires an OpenAI-compatible provider (this channel is ${engine})`; lastStatus = 400; continue; }
    const url = upstreamUrl('openai', attempt.provider.baseUrl, kind);
    lastUrl = url;
    const headers = upstreamHeaders('openai', attempt.key.value);
    const upBody = { ...body };
    if (upBody.model) upBody.model = attempt.upstreamModel;
    const t0 = nowMs();
    const r = await callUpstream(url, headers, upBody, timeoutMs);
    if (!r.ok) { lastError = `upstream network error: ${r.error}`; lastStatus = 502; ctx.waitUntil(markKeyResult(env, attempt.provider.id, attempt.key.id, false, null)); continue; }
    const upstream = r.res;
    const latency = nowMs() - t0;
    if (!upstream.ok) {
      const errText = await upstream.text().catch(() => '');
      lastStatus = upstream.status; lastError = errText.slice(0, 2000) || `upstream ${upstream.status}`;
      ctx.waitUntil(markKeyResult(env, attempt.provider.id, attempt.key.id, false, null));
      if (RETRYABLE_STATUS.has(upstream.status)) continue;
      ctx.waitUntil(logRequest(env, apiKey, model, attempt, { in: 0, out: 0 }, 0, latency, upstream.status, false, false, lastError, request, smartNote));
      return errorPassThrough(upstream.status, lastError, 'openai', 'application/json', url);
    }
    ctx.waitUntil(markKeyResult(env, attempt.provider.id, attempt.key.id, true, latency));

    /* is this a streaming endpoint? (responses with stream:true, speech is binary) */
    const ct = upstream.headers.get('Content-Type') || '';
    const isSSE = ct.includes('text/event-stream');
    const logUsage = async (usage, streamed) => {
      const u = { in: usage.in || estimateRequestTokens(body), out: usage.out || 0 };
      const cost = computeCost(model, u.in, u.out, await getPricingOverrides(env));
      ctx.waitUntil(logRequest(env, apiKey, model, attempt, u, cost, nowMs() - started, 200, true, streamed, '', request, smartNote));
    };

    if (isSSE) {
      /* transparent SSE pipe with usage accounting */
      const { readable, writable } = new TransformStream();
      const writer = writable.getWriter();
      const pump2 = (async () => {
        const parser = new SSEParser();
        const reader = upstream.body.getReader();
        const dec2 = new TextDecoder();
        let usage = { in: 0, out: 0 }, acc = '';
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            const text = dec2.decode(value, { stream: true });
            await writer.write(new TextEncoder().encode(text));
            for (const data of parser.feed(text)) {
              try {
                const j = JSON.parse(data);
                if (j.usage) { usage.in = j.usage.input_tokens || j.usage.prompt_tokens || usage.in; usage.out = j.usage.output_tokens || j.usage.completion_tokens || usage.out; }
                if (j.type === 'response.completed' && j.response && j.response.usage) { usage.in = j.response.usage.input_tokens || usage.in; usage.out = j.response.usage.output_tokens || usage.out; }
                const delta = j.choices && j.choices[0] && j.choices[0].delta;
                if (delta && delta.content) acc += delta.content;
                if (j.response && j.response.output) { try { acc += JSON.stringify(j.response.output); } catch { } }
              } catch { }
            }
          }
          await writer.close();
          if (!usage.out && acc) usage.out = estimateTokens(acc);
          await logUsage(usage, true);
        } catch (e) {
          try { await writer.close(); } catch { }
          await logUsage(usage, true);
        }
      })();
      ctx.waitUntil(pump2);
      return new Response(readable, { status: 200, headers: withCors({ 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache', ...swapHdrs }) });
    }

    /* binary or JSON single response */
    const buf = await upstream.arrayBuffer();
    let usage = { in: 0, out: 0 };
    if (ct.includes('application/json')) {
      try {
        const j = JSON.parse(new TextDecoder().decode(buf));
        if (j.usage) { usage.in = j.usage.prompt_tokens || j.usage.input_tokens || 0; usage.out = j.usage.completion_tokens || j.usage.output_tokens || 0; }
        else if (j.data && Array.isArray(j.data)) { usage.in = estimateRequestTokens(body && (body.input || body.prompt)); }
      } catch { }
    } else {
      usage.in = estimateRequestTokens(body && (body.input || body.prompt || body.text));
    }
    await logUsage(usage, false);
    return new Response(buf, { status: 200, headers: { 'Content-Type': ct || 'application/octet-stream', ...swapHdrs } });
  }
  ctx.waitUntil(logRequest(env, apiKey, model, null, { in: 0, out: 0 }, 0, nowMs() - started, lastStatus, false, false, lastError, request, smartNote));
  return errorPassThrough(lastStatus, lastError || 'no suitable provider', 'openai', 'application/json', lastUrl);
}

/* ================================================================
   Embeddings (openai format in/out; gemini upstream supported)
   ================================================================ */
async function proxyEmbeddings(request, env, ctx, opts) {
  const { body, apiKey } = opts;
  const site = await getSiteSettings(env);
  const started = nowMs();
  let model = String(body.model || '');
  if (!model) return apiError(400, 'Missing "model".', 'invalid_request_error');

  /* smart swap: an embedding call with a chat model → best embedding model */
  let swapHdrs = {}, smartNote = '';
  const smart = await applyEndpointSmartRouting(env, 'embeddings', model, apiKey);
  if (smart.error) return apiError(smart.status, smart.message, smart.code);
  if (smart.swap) { model = smart.model; body.model = model; swapHdrs = smart.headers; smartNote = smart.swap.note; }

  const plan = await buildAttemptPlan(env, model, clampInt(site.maxAttempts, 1, 6, 3));
  if (!plan.length) return apiError(404, `No enabled provider serves model "${model}".`, 'model_not_found');

  let lastError = null, lastStatus = 502, lastUrl = null;
  for (const attempt of plan) {
    const engine = ENGINE_TYPES.has(attempt.provider.type) ? attempt.provider.type : 'openai';
    let url, upBody, headers = upstreamHeaders(engine, attempt.key.value);
    const t0 = nowMs();
    let r;
    if (engine === 'gemini') {
      url = upstreamUrl('gemini', attempt.provider.baseUrl, 'batchEmbed', attempt.upstreamModel);
      upBody = geminiEmbedBody(attempt.upstreamModel, body);
      r = await callUpstream(url, headers, upBody, clampInt(site.upstreamTimeoutMs, 5000, 600000, 120000));
    } else if (engine === 'openai') {
      url = upstreamUrl('openai', attempt.provider.baseUrl, 'embeddings');
      upBody = { ...body, model: attempt.upstreamModel };
      r = await callUpstream(url, headers, upBody, clampInt(site.upstreamTimeoutMs, 5000, 600000, 120000));
    } else {
      lastError = 'Anthropic does not provide embeddings.'; lastStatus = 400; continue;
    }
    if (!r.ok) { lastError = `upstream network error: ${r.error}`; lastStatus = 502; ctx.waitUntil(markKeyResult(env, attempt.provider.id, attempt.key.id, false, null)); continue; }
    const upstream = r.res;
    const latency = nowMs() - t0;
    lastUrl = url;
    if (!upstream.ok) {
      const errText = await upstream.text().catch(() => '');
      lastStatus = upstream.status; lastError = errText || `upstream ${upstream.status}`;
      ctx.waitUntil(markKeyResult(env, attempt.provider.id, attempt.key.id, false, null));
      if (RETRYABLE_STATUS.has(upstream.status)) continue;
      ctx.waitUntil(logRequest(env, apiKey, model, attempt, { in: 0, out: 0 }, 0, latency, upstream.status, false, false, lastError, request, smartNote));
      return errorPassThrough(upstream.status, lastError, 'openai', 'application/json', url);
    }
    ctx.waitUntil(markKeyResult(env, attempt.provider.id, attempt.key.id, true, latency));
    const text = await upstream.text();
    let outJson;
    try {
      const j = JSON.parse(text);
      if (engine === 'gemini') outJson = geminiEmbedToOpenai(j, model);
      else outJson = j;
    } catch { outJson = { error: { message: 'bad upstream response' } }; }
    const inTok = estimateRequestTokens(body.input);
    const cost = computeCost(model, inTok, 0, await getPricingOverrides(env));
    ctx.waitUntil(logRequest(env, apiKey, model, attempt, { in: inTok, out: 0 }, cost, nowMs() - started, 200, true, false, '', request, smartNote));
    return jsonResp(200, outJson, { ...CORS_HEADERS, ...swapHdrs });
  }
  ctx.waitUntil(logRequest(env, apiKey, model, null, { in: 0, out: 0 }, 0, nowMs() - started, lastStatus, false, false, lastError, request, smartNote));
  return errorPassThrough(lastStatus, lastError || 'no suitable provider', 'openai', 'application/json', lastUrl);
}

/* ---------- model catalog ---------- */
async function buildModelsCatalog(env, apiKey) {
  const providers = await listProviders(env);
  const models = new Map();
  for (const p of providers) {
    if (!p.enabled) continue;
    const activeKeys = (p.keys || []).filter(k => k.enabled !== false && k.value);
    if (!activeKeys.length) continue;
    const names = new Set([...(p.models || []), ...Object.keys(p.modelMapping || {})]);
    for (const n of names) {
      if (!models.has(n)) models.set(n, []);
      models.get(n).push({ id: p.id, name: p.name, type: p.type });
    }
  }
  let list = [...models.keys()].sort();
  if (apiKey && apiKey.allowedModels && apiKey.allowedModels.length) {
    list = list.filter(m => modelAllowed(apiKey.allowedModels, m));
  }
  return { list, detail: models };
}


/* ================================================================
   Admin REST API  (/api/admin/*)
   ================================================================ */

function providerSanitized(p) { return p; }

function sanitizeKeyOut(k) {
  return { ...k };
}

async function readBodyJson(request) {
  try {
    const t = await request.text();
    if (!t) return {};
    return JSON.parse(t);
  } catch { return {}; }
}

/* ---- provider payload validation ---- */
function providerFromBody(b, existing) {
  const preset = String(b.preset || (existing && existing.preset) || 'custom');
  let type = String(b.type || (existing && existing.type) || 'openai');
  if (!['openai', 'anthropic', 'gemini', 'workers'].includes(type)) type = 'openai';
  /* Workers AI channels run inside the Worker through the AI binding —
     no real Base URL or key needed (a placeholder is kept for the UI) */
  if (type === 'workers') {
    const baseUrl = 'https://workers.ai';
    let models = b.models;
    if (typeof models === 'string') models = models.split(/[\n,]/).map(s => s.trim()).filter(Boolean);
    if (!Array.isArray(models)) models = [...WORKERS_AI_MODELS];
    models = [...new Set(models.map(m => String(m).trim()).filter(Boolean))];
    return {
      provider: {
        id: existing ? existing.id : uid(),
        name: String(b.name || (existing && existing.name) || 'Cloudflare Workers AI').slice(0, 60),
        preset: 'cfworkers', type, baseUrl,
        models, modelMapping: {}, keys: [{
          id: (existing && existing.keys && existing.keys[0] && existing.keys[0].id) || uid(),
          label: 'AI binding', value: 'cf-ai-binding', enabled: true,
          status: (existing && existing.keys && existing.keys[0] && existing.keys[0].status) || 'unknown',
          failCount: 0, coolUntil: 0,
        }],
        weight: clampInt(b.weight, 1, 100, existing ? existing.weight : 10),
        priority: clampInt(b.priority, 0, 100, existing ? existing.priority : 0),
        enabled: b.enabled !== undefined ? !!b.enabled : (existing ? existing.enabled : true),
        notes: String(b.notes || (existing && existing.notes) || '').slice(0, 500),
        status: existing ? existing.status : 'unknown',
        latencyMs: existing ? existing.latencyMs : null,
        testedAt: existing ? existing.testedAt : null,
        createdAt: existing ? existing.createdAt : nowISO(),
        updatedAt: nowISO(),
      },
    };
  }
  const baseUrl = normalizeBase(String(b.baseUrl || (existing && existing.baseUrl) || ''));
  if (!/^https?:\/\//i.test(baseUrl)) return { err: 'base_url_invalid' };
  let models = b.models;
  if (typeof models === 'string') models = models.split(/[\n,]/).map(s => s.trim()).filter(Boolean);
  if (!Array.isArray(models)) models = [];
  models = [...new Set(models.map(m => String(m).replace(/^models\//, '').trim()).filter(Boolean))];
  let modelMapping = b.modelMapping;
  if (typeof modelMapping === 'string') modelMapping = jsonSafeParse(modelMapping, {});
  if (!modelMapping || typeof modelMapping !== 'object' || Array.isArray(modelMapping)) modelMapping = {};
  for (const [k, v] of Object.entries(modelMapping)) if (!v || typeof v !== 'string') delete modelMapping[k];
  let keys = b.keys;
  if (typeof keys === 'string') keys = keys.split(/\n/).map(s => s.trim()).filter(Boolean);
  if (keys && !Array.isArray(keys)) keys = [];
  let keyObjs;
  if (keys && keys.length && typeof keys[0] === 'string') {
    keyObjs = keys.filter(Boolean).map(v => ({ id: uid(), label: '', value: String(v), enabled: true, status: 'unknown', failCount: 0, coolUntil: 0 }));
  } else {
    keyObjs = (keys || (existing && existing.keys) || []).map(k => ({
      id: k.id || uid(), label: k.label || '', value: String(k.value || '').trim(),
      enabled: k.enabled !== false, status: k.status || 'unknown', failCount: k.failCount || 0, coolUntil: k.coolUntil || 0,
    })).filter(k => k.value);
  }
  if (!keyObjs.length) return { err: 'no_keys' };
  return {
    provider: {
      id: existing ? existing.id : uid(),
      name: String(b.name || (existing && existing.name) || 'Provider').slice(0, 60),
      preset, type, baseUrl,
      models, modelMapping, keys: keyObjs,
      weight: clampInt(b.weight, 1, 100, existing ? existing.weight : 10),
      priority: clampInt(b.priority, 0, 100, existing ? existing.priority : 0),
      enabled: b.enabled !== undefined ? !!b.enabled : (existing ? existing.enabled : true),
      notes: String(b.notes || (existing && existing.notes) || '').slice(0, 500),
      status: existing ? existing.status : 'unknown',
      latencyMs: existing ? existing.latencyMs : null,
      testedAt: existing ? existing.testedAt : null,
      createdAt: existing ? existing.createdAt : nowISO(),
      updatedAt: nowISO(),
    },
  };
}

/* ---- provider test (models endpoint + latency) ---- */
async function testProviderChannel(env, p) {
  const key = (p.keys || []).find(k => k.enabled !== false && k.value);
  if (!key) return { status: 'invalid', error: 'no key', models: [] };
  /* Workers AI: verify the binding with a tiny generation */
  if (p.type === 'workers') {
    const t0 = nowMs();
    if (!env || !env.AI || typeof env.AI.run !== 'function') {
      return { status: 'error', error: 'AI binding missing — add an "AI" binding in the Cloudflare dashboard (Workers → Settings → Bindings).', models: [] };
    }
    try {
      await env.AI.run('@cf/meta/llama-3.2-1b-instruct', { messages: [{ role: 'user', content: 'hi' }], max_tokens: 1 });
      return { status: 'valid', latency: nowMs() - t0, models: [], httpStatus: 0, url: 'AI binding', bodyType: 'json', error: '' };
    } catch (e) {
      return { status: 'error', error: String((e && e.message) || e), models: [] };
    }
  }
  let url, headers;
  if (p.type === 'gemini') {
    const b = normalizeBase(p.baseUrl);
    url = `${b}/v1beta/models`;
    headers = { 'x-goog-api-key': key.value };
  } else if (p.type === 'anthropic') {
    const b = normalizeBase(p.baseUrl);
    url = b.endsWith('/v1') ? b + '/models' : b + '/v1/models';
    headers = { 'x-api-key': key.value, 'anthropic-version': '2023-06-01' };
  } else {
    url = upstreamUrl('openai', p.baseUrl, 'models');
    headers = { 'Authorization': 'Bearer ' + key.value };
  }
  const t0 = nowMs();
  let res;
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 15000);
    res = await fetch(url, { headers, signal: ctrl.signal });
    clearTimeout(timer);
  } catch (e) {
    return { status: 'error', error: String((e && e.message) || e), models: [], url };
  }
  const latency = nowMs() - t0;
  const bodyText = await res.text().catch(() => '');
  const isHtml = /^<!doctype|^<html|^<head|^<body|<\/html>/i.test(bodyText.trim());
  let models = [];
  try {
    const j = JSON.parse(bodyText);
    let arr = null;
    if (Array.isArray(j)) arr = j;
    else if (j && Array.isArray(j.data)) arr = j.data;
    else if (j && Array.isArray(j.models)) arr = j.models;
    if (arr) models = arr.map(x => typeof x === 'string' ? x : (x.id || x.name || '')).filter(Boolean).map(s => String(s).replace(/^models\//, '')).slice(0, 500);
  } catch { }
  let status, error = '';
  if (res.status === 401 || res.status === 403) {
    status = 'invalid'; error = `HTTP ${res.status} — the upstream rejected the key`;
  } else if (res.status === 429) {
    status = 'warn'; error = 'HTTP 429 — rate limited (connection works)';
  } else if (res.ok) {
    status = 'valid';
  } else if (isHtml) {
    status = 'error'; error = `HTTP ${res.status} — the service returned an HTML page instead of JSON; the Base URL is probably wrong`;
  } else if (res.status === 404) {
    status = 'warn'; error = 'HTTP 404 — the models endpoint does not exist on this service (connection works, check models manually)';
  } else {
    status = 'error'; error = `HTTP ${res.status}`;
  }
  return { status, latency, models, httpStatus: res.status, url, bodyType: isHtml ? 'html' : 'json', error };
}

/* ---- full health check: test EVERY key of a provider ----
   ("تست گیرنده" — used by the per-key test button, test-all sweep and
   the automatic cron sweep) */
async function testProviderChannelSafe(env, p) {
  if (p.type === 'workers') {
    const r = await testProviderChannel(env, p);
    return {
      status: r.status, latency: r.latency || null, models: r.models || [], url: r.url,
      httpStatus: r.httpStatus, error: r.error,
      keyResults: (p.keys || []).map(k => ({ id: k.id, label: k.label || 'AI binding', status: r.status === 'valid' ? 'valid' : 'error', latency: r.latency || null, error: r.error || '' })),
    };
  }
  /* keyless free providers (placeholder key) test like a channel */
  const keyResults = [];
  let firstModels = [];
  for (const k of (p.keys || []).filter(x => x.enabled !== false && x.value)) {
    const single = { ...p, keys: [k] };
    const r = await testProviderChannel(env, single);
    if (!firstModels.length) firstModels = r.models || [];
    keyResults.push({
      id: k.id, label: k.label || '',
      status: r.status === 'error' ? 'error' : r.status,
      latency: r.latency || null, error: r.error || '',
      httpStatus: r.httpStatus, url: r.url, models: (r.models || []).length,
    });
  }
  const valid = keyResults.filter(k => k.status === 'valid').length;
  const total = keyResults.length || 1;
  const status = valid === 0 ? (keyResults.every(k => k.status === 'error') ? 'error' : 'invalid')
    : valid < total ? 'warn' : 'valid';
  const latencies = keyResults.filter(k => k.latency).map(k => k.latency);
  return {
    status, latency: latencies.length ? Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length) : null,
    models: firstModels, error: valid === 0 ? (keyResults[0] && keyResults[0].error) || '' : '',
    keyResults,
  };
}

/* ---- ApiPad import ----
   Accepts everything the ApiPad desktop app can export:
   - JSON v2: {app:"apipad", version:2, providers:[{name, baseUrl, auth, keys:[{label, value, models, …}]}]}
   - JSON v1 (legacy data.json): {keys:[{apiKey, baseUrl, models, description}]}
   - .env export: OPENAI_API_KEY=… / OPENAI_BASE_URL=… pairs (slug_API_KEY / slug_BASE_URL)
   Keys are merged into channels with the same Base URL (or a new channel
   is created with the preset auto-detected from the URL). */
async function importApiPadData(env, raw) {
  let doc = null;
  const text = String(raw || '').trim();
  if (!text) return { ok: false, error: 'empty_input' };
  /* try JSON first, then .env */
  try { doc = JSON.parse(text); } catch { doc = null; }
  const channels = []; /* {name, baseUrl, type, preset, keys:[{label,value}], models:[]} */
  if (doc) {
    const providers = doc.providers || doc.channels || (Array.isArray(doc.keys) && doc.app !== 'apipad' ? null : null);
    if (Array.isArray(providers)) {
      /* ApiPad v2 */
      for (const p of providers) {
        const baseUrl = String(p.baseUrl || '').trim();
        if (!/^https?:\/\//i.test(baseUrl)) continue;
        const auth = String(p.auth || '').toLowerCase();
        let type = 'openai';
        if (auth === 'xapikey' || /api\.anthropic\.com/i.test(baseUrl)) type = 'anthropic';
        else if (auth === 'query' || /generativelanguage\.googleapis\.com/i.test(baseUrl)) type = 'gemini';
        const keys = [];
        for (const k of (p.keys || [])) {
          if (!k || !k.value) continue;
          keys.push({ label: k.label || '', value: String(k.value), models: Array.isArray(k.models) ? k.models : [] });
        }
        if (!keys.length) continue;
        channels.push({ name: String(p.name || 'Provider').slice(0, 60), baseUrl, type, keys, models: keys.reduce((a, k) => [...a, ...(k.models || [])], []) });
      }
    } else if (Array.isArray(doc.keys) && doc.keys.length && doc.keys.some(k => k && (k.apiKey || k.key))) {
      /* ApiPad v1 (legacy flat data.json) */
      for (const k of doc.keys) {
        const value = k.apiKey || k.key;
        const baseUrl = String(k.baseUrl || '').trim();
        if (!value || !/^https?:\/\//i.test(baseUrl || '')) continue;
        const hint = hintForUrl(baseUrl) || {};
        let type = 'openai';
        if (/api\.anthropic\.com/i.test(baseUrl)) type = 'anthropic';
        else if (/generativelanguage\.googleapis\.com/i.test(baseUrl)) type = 'gemini';
        channels.push({
          name: String(k.name || hint.name || 'Provider').slice(0, 60), baseUrl, type,
          keys: [{ label: String(k.description || k.name || '').slice(0, 40), value: String(value), models: [] }],
          models: Array.isArray(k.models) ? k.models.map(String) : [],
        });
      }
    } else {
      return { ok: false, error: 'unrecognized_json' };
    }
  } else {
    /* .env format: SLUG_API_KEY=… + SLUG_BASE_URL=… (or *_KEY / *_URL) */
    const lines = text.split(/\r?\n/);
    const map = new Map(); /* slug -> {key, base} */
    let lastName = '';
    for (const line of lines) {
      const m = /^\s*(?:export\s+)?([A-Za-z0-9_]+)\s*=\s*(.*)\s*$/.exec(line);
      if (!m) continue;
      const name = m[1], value = m[2].replace(/^['"]|['"]$/g, '');
      if (!value) continue;
      const slug = name.replace(/_(API_KEY|KEY|BASE_URL|URL)$/i, '').replace(/_+$/, '');
      if (!map.has(slug)) map.set(slug, {});
      const e = map.get(slug);
      if (/_(API_KEY|KEY)$/i.test(name)) { e.key = value; lastName = slug; }
      else if (/_(BASE_URL|URL)$/i.test(name)) { e.base = value; lastName = slug; }
    }
    for (const [slug, e] of map) {
      if (!e.key) continue;
      const baseUrl = e.base || 'https://api.openai.com/v1';
      if (!/^https?:\/\//i.test(baseUrl)) continue;
      const hint = hintForUrl(baseUrl) || {};
      let type = 'openai';
      if (/api\.anthropic\.com/i.test(baseUrl)) type = 'anthropic';
      else if (/generativelanguage\.googleapis\.com/i.test(baseUrl)) type = 'gemini';
      channels.push({ name: (hint.name || slug).slice(0, 60), baseUrl, type, keys: [{ label: slug.slice(0, 40), value: e.key, models: [] }], models: [] });
    }
  }
  if (!channels.length) return { ok: false, error: 'no_keys_found' };

  /* merge into existing channels (same Base URL, /v1 suffix insensitive) or create new ones */
  const sameBase = (a, b) => {
    const strip = u => normalizeBase(String(u || '')).replace(/\/(v1|v1beta|v2|api)$/i, '');
    return strip(a) === strip(b);
  };
  const providers = await listProviders(env);
  let added = 0, merged = 0, skippedKeys = 0, createdProviders = 0;
  for (const ch of channels) {
    const norm = normalizeBase(ch.baseUrl);
    let target = providers.find(p => p.type !== 'workers' && sameBase(p.baseUrl, norm));
    if (!target) {
      const hint = hintForUrl(norm) || {};
      target = {
        id: uid(), name: ch.name || hint.name || 'Provider', preset: hint.preset || 'custom', type: ch.type,
        baseUrl: norm, models: [], modelMapping: {}, keys: [],
        weight: 10, priority: 0, enabled: true, notes: 'از خروجی ApiPad وارد شد',
        status: 'unknown', latencyMs: null, testedAt: null, createdAt: nowISO(), updatedAt: nowISO(),
      };
      providers.push(target);
      createdProviders++;
    }
    /* merge keys (skip duplicates) + models */
    const newModels = new Set(target.models || []);
    for (const m of (ch.models || [])) if (m) newModels.add(String(m).replace(/^models\//, ''));
    let changed = false;
    for (const k of ch.keys) {
      if ((target.keys || []).some(x => x.value === k.value)) { skippedKeys++; continue; }
      target.keys.push({ id: uid(), label: k.label || '', value: k.value, enabled: true, status: 'unknown', failCount: 0, coolUntil: 0 });
      added++;
      changed = true;
    }
    if (changed || (ch.models || []).length) {
      target.models = [...newModels].slice(0, 400);
      merged++;
    }
    await upsertProvider(env, target);
  }
  invalidateProviders();
  return { ok: true, providers: createdProviders, keys: added, mergedChannels: merged, duplicateKeysSkipped: skippedKeys };
}

/* ================================================================ */
async function handleAdminApi(request, env, ctx, path, url) {
  const method = request.method;
  const DB_MISSING = !env.DB;

  /* ---------- public bootstrap ---------- */
  if (path === '/api/admin/state' && (method === 'GET' || method === 'POST')) {
    if (DB_MISSING) return jsonResp(503, { ok: false, error: 'DB_MISSING', message: 'D1 binding `DB` not found. Create a D1 database and bind it to this Worker with variable name DB.' });
    await initSchema(env);
    await ensureAutoProviders(env);
    const passState = await getAdminPassState(env);
    const site = await getSiteSettings(env);
    return jsonResp(200, {
      ok: true, app: APP_NAME, version: APP_VERSION,
      needSetup: passState.mode === 'setup',
      passMode: passState.mode === 'env' ? 'env' : 'stored',
      site: { name: site.name, tagline: site.tagline },
      workersAI: !!env.AI,
    });
  }

  if (DB_MISSING) return jsonResp(503, { ok: false, error: 'DB_MISSING' });
  await initSchema(env);

  /* ---------- setup / login (no session yet) ---------- */
  if (path === '/api/admin/setup' && method === 'POST') {
    const passState = await getAdminPassState(env);
    if (passState.mode !== 'setup') return jsonResp(400, { ok: false, error: 'already_configured' });
    const b = await readBodyJson(request);
    const pass = String(b.password || '');
    if (pass.length < 8) return jsonResp(400, { ok: false, error: 'too_short', message: 'Password must be at least 8 characters.' });
    await setAdminPassword(env, pass);
    const s = await issueSession(env);
    return jsonResp(200, { ok: true }, { 'Set-Cookie': s.cookie });
  }

  if (path === '/api/admin/login' && method === 'POST') {
    const ip = clientIp(request);
    if (loginThrottled(ip)) return jsonResp(429, { ok: false, error: 'rate_limited', message: 'Too many attempts. Try again in a few minutes.' });
    const b = await readBodyJson(request);
    const okPass = await verifyAdminPassword(env, String(b.password || ''));
    if (!okPass) { recordLoginFail(ip); return jsonResp(401, { ok: false, error: 'wrong_password' }); }
    recordLoginOk(ip);
    const s = await issueSession(env);
    return jsonResp(200, { ok: true }, { 'Set-Cookie': s.cookie });
  }

  /* ---------- everything below requires a session ---------- */
  const guard = await requireAdmin(request, env);
  if (!guard.ok) return guard.resp;

  if (path === '/api/admin/logout' && method === 'POST') {
    return jsonResp(200, { ok: true }, { 'Set-Cookie': clearSessionCookie() });
  }
  if (path === '/api/admin/me' && method === 'GET') {
    const site = await getSiteSettings(env);
    return jsonResp(200, { ok: true, version: APP_VERSION, site });
  }

  /* ---------- providers ---------- */
  if (path === '/api/admin/providers' && method === 'GET') {
    const list = await listProviders(env);
    return jsonResp(200, { ok: true, providers: list.map(providerSanitized) });
  }
  if (path === '/api/admin/providers' && method === 'POST') {
    const b = await readBodyJson(request);
    const { provider, err } = providerFromBody(b, null);
    if (err) return jsonResp(400, { ok: false, error: err });
    await upsertProvider(env, provider);
    return jsonResp(200, { ok: true, provider: providerSanitized(provider) });
  }
  let m = /^\/api\/admin\/providers\/([A-Za-z0-9_-]+)$/.exec(path);
  if (m) {
    const id = m[1];
    const existing = await getProvider(env, id);
    if (!existing) return jsonResp(404, { ok: false, error: 'not_found' });
    if (method === 'GET') return jsonResp(200, { ok: true, provider: providerSanitized(existing) });
    if (method === 'PUT') {
      const b = await readBodyJson(request);
      const { provider, err } = providerFromBody(b, existing);
      if (err) return jsonResp(400, { ok: false, error: err });
      await upsertProvider(env, provider);
      return jsonResp(200, { ok: true, provider: providerSanitized(provider) });
    }
    if (method === 'DELETE') { await deleteProvider(env, id); return jsonResp(200, { ok: true }); }
  }
  m = /^\/api\/admin\/providers\/([A-Za-z0-9_-]+)\/test$/.exec(path);
  if (m && method === 'POST') {
    const p = await getProvider(env, m[1]);
    if (!p) return jsonResp(404, { ok: false, error: 'not_found' });
    const r = await testProviderChannel(env, p);
    p.status = r.status; p.latencyMs = r.status === 'valid' || r.status === 'warn' ? r.latency : null; p.testedAt = nowISO();
    if (r.models && r.models.length && (await readBodyJson(request)).saveModels !== false) {
      p.models = [...new Set([...r.models])].slice(0, 400);
    }
    await upsertProvider(env, { ...p, updatedAt: nowISO() });
    return jsonResp(200, { ok: true, result: { status: r.status, latency: r.latency, error: r.error, url: r.url, httpStatus: r.httpStatus, modelCount: (p.models || []).length }, provider: providerSanitized(p) });
  }
  m = /^\/api\/admin\/providers\/([A-Za-z0-9_-]+)\/test-keys$/.exec(path);
  if (m && method === 'POST') {
    /* per-key health check: every key of this channel is tested
       individually ("تست گیرنده فعال بودن کلید") */
    const p = await getProvider(env, m[1]);
    if (!p) return jsonResp(404, { ok: false, error: 'not_found' });
    const r = await testProviderChannelSafe(env, p);
    const keyResults = r.keyResults || [];
    const np = { ...p, status: r.status, latencyMs: r.latency, testedAt: nowISO() };
    if (keyResults.length) {
      np.keys = p.keys.map(k => {
        const kr = keyResults.find(x => x.id === k.id);
        return kr ? { ...k, status: kr.status === 'error' ? 'invalid' : kr.status, lastLatency: kr.latency, failCount: kr.status === 'valid' ? 0 : (k.failCount || 0) } : k;
      });
    }
    await upsertProvider(env, { ...np, updatedAt: nowISO() });
    return jsonResp(200, {
      ok: true,
      result: { status: r.status, latency: r.latency, error: r.error, keys: keyResults.length },
      keyResults,
      provider: providerSanitized(np),
    });
  }
  m = /^\/api\/admin\/providers\/([A-Za-z0-9_-]+)\/fetch-models$/.exec(path);
  if (m && method === 'POST') {
    const p = await getProvider(env, m[1]);
    if (!p) return jsonResp(404, { ok: false, error: 'not_found' });
    const r = await testProviderChannel(env, p);
    return jsonResp(200, { ok: true, models: r.models || [], status: r.status, error: r.error, url: r.url, httpStatus: r.httpStatus });
  }
  if (path === '/api/admin/providers/fetch-models-preview' && method === 'POST') {
    /* test an ad-hoc (unsaved) provider config — used by the provider modal */
    const b = await readBodyJson(request);
    const baseUrl = String(b.baseUrl || '').trim().replace(/\/+$/, '');
    if (!/^https?:\/\//i.test(baseUrl)) return jsonResp(400, { ok: false, error: 'base_url_invalid' });
    let type = String(b.type || 'openai');
    if (!['openai', 'anthropic', 'gemini'].includes(type)) type = 'openai';
    const key = String(b.key || '').trim();
    if (!key) return jsonResp(400, { ok: false, error: 'no_keys' });
    const fake = { type, baseUrl, keys: [{ id: 'tmp', value: key, enabled: true }] };
    const r = await testProviderChannel(env, fake);
    return jsonResp(200, { ok: true, models: r.models || [], status: r.status, error: r.error, url: r.url, httpStatus: r.httpStatus });
  }
  if (path === '/api/admin/providers/test-all' && method === 'POST') {
    /* full sweep: every provider, every key — parallel (4 at a time) so
       the whole health check finishes ~4× faster; keeps the smart
       router's latency/failure data fresh */
    const list = await listProviders(env);
    const results = await mapPool(list, 4, async p => {
      if (!p.enabled) return { id: p.id, name: p.name, status: 'disabled', latency: null, modelCount: (p.models || []).length, error: '', keys: 0, keyResults: [] };
      const r = await testProviderChannelSafe(env, p);
      const np = { ...p, status: r.status, latencyMs: r.latency, testedAt: nowISO() };
      if (r.keyResults && r.keyResults.length) {
        np.keys = p.keys.map(k => {
          const kr = r.keyResults.find(x => x.id === k.id);
          return kr ? { ...k, status: kr.status === 'error' ? 'invalid' : kr.status, lastLatency: kr.latency, failCount: kr.status === 'valid' ? 0 : (k.failCount || 0) } : k;
        });
      }
      if (r.models && r.models.length) np.models = [...new Set(r.models)].slice(0, 400);
      await upsertProvider(env, { ...np, updatedAt: nowISO() });
      return { id: p.id, name: p.name, status: r.status, latency: r.latency, modelCount: (np.models || []).length, error: r.error, url: (r.keyResults && r.keyResults[0] && r.keyResults[0].url) || '', httpStatus: 0, keys: (r.keyResults || []).length, keyResults: r.keyResults || [] };
    });
    invalidateProviders();
    await setSetting(env, 'last_auto_test_at', nowISO());
    return jsonResp(200, { ok: true, results });
  }
  /* ApiPad import — paste the exported JSON/.env or upload it as {raw: "..."} */
  if (path === '/api/admin/import-apipad' && method === 'POST') {
    const b = await readBodyJson(request);
    const raw = b.raw !== undefined ? b.raw : (b.data !== undefined ? b.data : JSON.stringify(b));
    const r = await importApiPadData(env, raw);
    if (!r.ok) return jsonResp(400, { ok: false, error: r.error });
    return jsonResp(200, { ok: true, ...r });
  }
  /* Cloudflare Workers AI — binding status + enable/disable */
  if (path === '/api/admin/workers-ai' && method === 'GET') {
    const providers = await listProviders(env);
    const existing = providers.find(p => p.type === 'workers');
    return jsonResp(200, {
      ok: true,
      binding: !!env.AI,
      provider: existing ? { id: existing.id, name: existing.name, enabled: existing.enabled, models: existing.models || [] } : null,
      models: WORKERS_AI_MODELS,
    });
  }
  if (path === '/api/admin/workers-ai' && method === 'POST') {
    const b = await readBodyJson(request);
    const providers = await listProviders(env);
    let existing = providers.find(p => p.type === 'workers');
    if (b.action === 'enable') {
      if (!existing) {
        const { provider } = providerFromBody({ name: 'Cloudflare Workers AI', type: 'workers' }, null);
        await upsertProvider(env, provider);
        existing = provider;
      } else {
        await upsertProvider(env, { ...existing, enabled: true, updatedAt: nowISO() });
      }
    } else if (b.action === 'disable' && existing) {
      await upsertProvider(env, { ...existing, enabled: false, updatedAt: nowISO() });
    } else if (b.action === 'refresh-models' && existing) {
      await upsertProvider(env, { ...existing, models: [...WORKERS_AI_MODELS], updatedAt: nowISO() });
    } else {
      return jsonResp(400, { ok: false, error: 'bad_action' });
    }
    invalidateProviders();
    const np = await getProvider(env, existing.id);
    return jsonResp(200, { ok: true, provider: np ? providerSanitized(np) : null, binding: !!env.AI, models: WORKERS_AI_MODELS });
  }

  /* ---------- models catalog ---------- */
  if (path === '/api/admin/models' && method === 'GET') {
    const { list, detail } = await buildModelsCatalog(env, null);
    const overrides = await getPricingOverrides(env);
    const models = list.map(name => {
      const price = lookupPrice(name, overrides);
      const cat = categorizeModel(name);
      return {
        name,
        channels: detail.get(name).map(c => ({ id: c.id, name: c.name, type: c.type })),
        pricing: price || null,
        pricingCustom: !!(overrides && overrides[name.toLowerCase()]),
        caps: cat.caps,          /* capability ids (chat/vision/stt/…) */
        primary: cat.primary,   /* grouping category */
      };
    });
    return jsonResp(200, { ok: true, models, defaults: DEFAULT_PRICING, overrides, capMeta: MODEL_CAPS });
  }
  if (path === '/api/admin/models/pricing' && method === 'PUT') {
    const b = await readBodyJson(request);
    const name = String(b.model || '').toLowerCase().trim();
    if (!name) return jsonResp(400, { ok: false, error: 'model_required' });
    const overrides = await getPricingOverrides(env);
    if (b.reset) delete overrides[name];
    else {
      const pin = clampFloat(b.in, 0, 100000, 0), pout = clampFloat(b.out, 0, 100000, 0);
      overrides[name] = { in: pin, out: pout };
    }
    await savePricingOverrides(env, overrides);
    return jsonResp(200, { ok: true, overrides });
  }

  /* ---------- api keys ---------- */
  if (path === '/api/admin/keys' && method === 'GET') {
    const list = await listApiKeys(env);
    return jsonResp(200, { ok: true, keys: list.map(sanitizeKeyOut) });
  }
  if (path === '/api/admin/keys' && method === 'POST') {
    const b = await readBodyJson(request);
    const name = String(b.name || '').trim();
    if (!name) return jsonResp(400, { ok: false, error: 'name_required' });
    let allowed = b.allowedModels;
    if (typeof allowed === 'string') allowed = allowed.split(/[\n,]/).map(s => s.trim()).filter(Boolean);
    if (!Array.isArray(allowed)) allowed = [];
    const raw = genVirtualKey();
    const k = {
      id: uid(), name: name.slice(0, 60), key: raw, keyHash: await sha256Hex(raw),
      enabled: b.enabled !== undefined ? !!b.enabled : true,
      allowedModels: allowed,
      rpmLimit: clampInt(b.rpmLimit, 0, 100000, 0),
      quotaUsd: clampFloat(b.quotaUsd, 0, 1e9, 0),
      usedUsd: 0,
      quotaTokens: clampInt(b.quotaTokens, 0, 1e15, 0),
      usedTokens: 0,
      quotaRequests: clampInt(b.quotaRequests, 0, 1e12, 0),
      usedRequests: 0,
      expiresAt: b.expiresAt ? String(b.expiresAt).slice(0, 24) : null,
      note: String(b.note || '').slice(0, 500),
      createdAt: nowISO(), updatedAt: nowISO(), lastUsedAt: null,
    };
    await upsertApiKey(env, k);
    return jsonResp(200, { ok: true, key: { ...k } });
  }
  m = /^\/api\/admin\/keys\/([A-Za-z0-9_-]+)$/.exec(path);
  if (m) {
    const id = m[1];
    const existing = await getApiKeyById(env, id);
    if (!existing) return jsonResp(404, { ok: false, error: 'not_found' });
    if (method === 'GET') return jsonResp(200, { ok: true, key: sanitizeKeyOut(existing) });
    if (method === 'PUT') {
      const b = await readBodyJson(request);
      let allowed = b.allowedModels !== undefined ? b.allowedModels : existing.allowedModels;
      if (typeof allowed === 'string') allowed = allowed.split(/[\n,]/).map(s => s.trim()).filter(Boolean);
      if (!Array.isArray(allowed)) allowed = existing.allowedModels;
      const k = {
        ...existing,
        name: b.name !== undefined ? String(b.name).slice(0, 60) : existing.name,
        enabled: b.enabled !== undefined ? !!b.enabled : existing.enabled,
        allowedModels: allowed,
        rpmLimit: b.rpmLimit !== undefined ? clampInt(b.rpmLimit, 0, 100000, 0) : existing.rpmLimit,
        quotaUsd: b.quotaUsd !== undefined ? clampFloat(b.quotaUsd, 0, 1e9, 0) : existing.quotaUsd,
        quotaTokens: b.quotaTokens !== undefined ? clampInt(b.quotaTokens, 0, 1e15, 0) : existing.quotaTokens,
        quotaRequests: b.quotaRequests !== undefined ? clampInt(b.quotaRequests, 0, 1e12, 0) : existing.quotaRequests,
        expiresAt: b.expiresAt !== undefined ? (b.expiresAt ? String(b.expiresAt).slice(0, 24) : null) : existing.expiresAt,
        note: b.note !== undefined ? String(b.note).slice(0, 500) : existing.note,
        updatedAt: nowISO(),
      };
      await upsertApiKey(env, k);
      return jsonResp(200, { ok: true, key: sanitizeKeyOut(k) });
    }
    if (method === 'DELETE') { await deleteApiKey(env, id); return jsonResp(200, { ok: true }); }
  }
  m = /^\/api\/admin\/keys\/([A-Za-z0-9_-]+)\/regenerate$/.exec(path);
  if (m && method === 'POST') {
    const existing = await getApiKeyById(env, m[1]);
    if (!existing) return jsonResp(404, { ok: false, error: 'not_found' });
    const raw = genVirtualKey();
    const k = { ...existing, key: raw, keyHash: await sha256Hex(raw), updatedAt: nowISO() };
    await upsertApiKey(env, k);
    return jsonResp(200, { ok: true, key: sanitizeKeyOut(k) });
  }
  m = /^\/api\/admin\/keys\/([A-Za-z0-9_-]+)\/reset-usage$/.exec(path);
  if (m && method === 'POST') {
    const existing = await getApiKeyById(env, m[1]);
    if (!existing) return jsonResp(404, { ok: false, error: 'not_found' });
    const k = { ...existing, usedUsd: 0, usedTokens: 0, usedRequests: 0, updatedAt: nowISO() };
    await upsertApiKey(env, k);
    return jsonResp(200, { ok: true, key: sanitizeKeyOut(k) });
  }

  /* ---------- logs ---------- */
  if (path === '/api/admin/logs' && method === 'GET') {
    const where = []; const params = [];
    const keyId = url.searchParams.get('key');
    const providerId = url.searchParams.get('provider');
    const model = url.searchParams.get('model');
    const status = url.searchParams.get('status');
    const from = url.searchParams.get('from');
    const to = url.searchParams.get('to');
    const search = url.searchParams.get('q');
    if (keyId) { where.push('key_id = ?'); params.push(keyId); }
    if (providerId) { where.push('provider_id = ?'); params.push(providerId); }
    if (model) { where.push('model = ?'); params.push(model); }
    if (status === 'ok') where.push('ok = 1');
    if (status === 'error') where.push('ok = 0');
    if (from) { where.push('ts >= ?'); params.push(from + (from.length === 10 ? 'T00:00:00' : '')); }
    if (to) { where.push('ts <= ?'); params.push(to + (to.length === 10 ? 'T23:59:59' : '')); }
    if (search) { where.push('(model LIKE ? OR key_name LIKE ? OR provider_name LIKE ? OR error LIKE ?)'); const s = `%${search}%`; params.push(s, s, s, s); }
    const page = clampInt(url.searchParams.get('page'), 1, 100000, 1);
    const perPage = clampInt(url.searchParams.get('perPage'), 10, 200, 20);
    const whereSql = where.length ? 'WHERE ' + where.join(' AND ') : '';
    const totalRow = await env.DB.prepare(`SELECT COUNT(*) AS n FROM logs ${whereSql}`).bind(...params).first();
    const { results } = await env.DB.prepare(`SELECT * FROM logs ${whereSql} ORDER BY id DESC LIMIT ? OFFSET ?`).bind(...params, perPage, (page - 1) * perPage).all();
    return jsonResp(200, { ok: true, total: totalRow ? totalRow.n : 0, page, perPage, logs: results || [] });
  }
  if (path === '/api/admin/logs' && method === 'DELETE') {
    await env.DB.prepare('DELETE FROM logs').run();
    await env.DB.prepare('DELETE FROM usage_daily').run();
    return jsonResp(200, { ok: true });
  }
  if (path === '/api/admin/logs/cleanup' && method === 'POST') {
    await purgeOldLogs(env);
    return jsonResp(200, { ok: true });
  }

  /* ---------- stats ---------- */
  if (path === '/api/admin/stats' && method === 'GET') {
    const days = clampInt(url.searchParams.get('days'), 1, 90, 14);
    const sinceDay = dayStr(new Date(nowMs() - (days - 1) * 86400000));
    const sinceTs = new Date(nowMs() - (days - 1) * 86400000).toISOString();
    const today = dayStr();
    const totals = await env.DB.prepare(`SELECT COUNT(*) AS requests, COALESCE(SUM(input_tokens),0) AS tin, COALESCE(SUM(output_tokens),0) AS tout, COALESCE(SUM(cost),0) AS cost, COALESCE(AVG(latency_ms),0) AS avg_lat FROM logs WHERE ts >= ?`).bind(sinceTs).first();
    const todayRow = await env.DB.prepare(`SELECT COUNT(*) AS requests, COALESCE(SUM(input_tokens),0) AS tin, COALESCE(SUM(output_tokens),0) AS tout, COALESCE(SUM(cost),0) AS cost FROM logs WHERE ts >= ?`).bind(today + 'T00:00:00').first();
    const errRow = await env.DB.prepare(`SELECT COUNT(*) AS n FROM logs WHERE ts >= ? AND ok = 0`).bind(sinceTs).first();
    const byDay = await env.DB.prepare(`SELECT day, SUM(requests) AS requests, SUM(errors) AS errors, SUM(input_tokens) AS tin, SUM(output_tokens) AS tout, SUM(cost) AS cost FROM usage_daily WHERE day >= ? GROUP BY day ORDER BY day ASC`).bind(sinceDay).all();
    const byModel = await env.DB.prepare(`SELECT model, SUM(requests) AS requests, SUM(input_tokens+output_tokens) AS tokens, SUM(cost) AS cost FROM usage_daily WHERE day >= ? GROUP BY model ORDER BY requests DESC LIMIT 20`).bind(sinceDay).all();
    const byProviderRaw = await env.DB.prepare(`SELECT provider_id, SUM(requests) AS requests, SUM(input_tokens+output_tokens) AS tokens, SUM(cost) AS cost FROM usage_daily WHERE day >= ? GROUP BY provider_id ORDER BY requests DESC LIMIT 20`).bind(sinceDay).all();
    const providers = await listProviders(env);
    const provMap = new Map(providers.map(p => [p.id, p.name]));
    const provAgg = new Map();
    for (const row of byProviderRaw.results || []) {
      const pid = row.provider_id || '';
      if (!provAgg.has(pid)) provAgg.set(pid, { id: pid, name: provMap.get(pid) || '—', requests: 0, tokens: 0, cost: 0 });
      const a = provAgg.get(pid);
      a.requests += row.requests; a.tokens += row.input_tokens + row.output_tokens; a.cost += row.cost;
    }
    const keyAgg = await env.DB.prepare(`SELECT key_id, SUM(requests) AS requests, SUM(input_tokens) AS tin, SUM(output_tokens) AS tout, SUM(cost) AS cost FROM usage_daily WHERE day >= ? GROUP BY key_id`).bind(sinceDay).all();
    const keys = await listApiKeys(env);
    const keyMap = new Map(keys.map(k => [k.id, k.name]));
    const keyAggMap = new Map();
    for (const row of keyAgg.results || []) {
      const kid = row.key_id || '';
      if (!keyAggMap.has(kid)) keyAggMap.set(kid, { id: kid, name: keyMap.get(kid) || '—', requests: 0, tokens: 0, cost: 0 });
      const a = keyAggMap.get(kid);
      a.requests += row.requests; a.tokens += row.tin + row.tout; a.cost += row.cost;
    }
    const recent = await env.DB.prepare('SELECT id, ts, key_name, provider_name, model, input_tokens, output_tokens, cost, latency_ms, status_code, ok, stream, error, smart_route FROM logs ORDER BY id DESC LIMIT 12').all();
    const activeKeys = keys.filter(k => k.enabled).length;
    const healthyChannels = providers.filter(p => p.enabled && p.status !== 'invalid').length;
    return jsonResp(200, {
      ok: true,
      totals: {
        requests: totals ? totals.requests : 0,
        tokens: (totals ? totals.tin + totals.tout : 0),
        cost: totals ? totals.cost : 0,
        avgLatency: totals ? Math.round(totals.avg_lat) : 0,
        errors: errRow ? errRow.n : 0,
      },
      today: {
        requests: todayRow ? todayRow.requests : 0,
        tokens: todayRow ? (todayRow.tin + todayRow.tout) : 0,
        cost: todayRow ? todayRow.cost : 0,
      },
      counts: { providers: providers.length, keys: keys.length, activeKeys, healthyChannels },
      byDay: byDay.results || [],
      byModel: byModel.results || [],
      byProvider: [...provAgg.values()].sort((a, b) => b.requests - a.requests),
      byKey: [...keyAggMap.values()].sort((a, b) => b.requests - a.requests),
      recent: recent.results || [],
    });
  }

  /* ---------- settings ---------- */
  if (path === '/api/admin/settings' && method === 'GET') {
    const site = await getSiteSettings(env);
    const passState = await getAdminPassState(env);
    return jsonResp(200, { ok: true, settings: site, passMode: passState.mode, version: APP_VERSION });
  }
  if (path === '/api/admin/settings' && method === 'PUT') {
    const b = await readBodyJson(request);
    const site = await saveSiteSettings(env, b);
    return jsonResp(200, { ok: true, settings: site });
  }
  if (path === '/api/admin/settings/change-password' && method === 'POST') {
    const b = await readBodyJson(request);
    const r = await changeAdminPassword(env, String(b.current || ''), String(b.next || ''));
    if (!r.ok) return jsonResp(400, { ok: false, error: r.error });
    return jsonResp(200, { ok: true });
  }

  /* ---------- export / import / cleanup ---------- */
  if (path === '/api/admin/export' && method === 'GET') {
    const providers = await listProviders(env);
    const keys = await listApiKeys(env);
    const site = await getSiteSettings(env);
    const overrides = await getPricingOverrides(env);
    return jsonResp(200, {
      ok: true, app: APP_NAME, version: APP_VERSION, exportedAt: nowISO(),
      settings: site, pricingOverrides: overrides, providers, keys,
    });
  }
  if (path === '/api/admin/import' && method === 'POST') {
    const b = await readBodyJson(request);
    if (!b || !b.app) return jsonResp(400, { ok: false, error: 'invalid_file' });
    let nProv = 0, nKeys = 0;
    for (const p of b.providers || []) {
      const { provider, err } = providerFromBody(p, await getProvider(env, p.id));
      if (!err) { await upsertProvider(env, provider); nProv++; }
    }
    for (const k of b.keys || []) {
      if (!k || !k.key || !k.keyHash) continue;
      await upsertApiKey(env, {
        id: k.id || uid(), name: String(k.name || 'key').slice(0, 60), key: String(k.key), keyHash: String(k.keyHash),
        enabled: k.enabled !== false,
        allowedModels: Array.isArray(k.allowedModels) ? k.allowedModels : [],
        rpmLimit: clampInt(k.rpmLimit, 0, 100000, 0),
        quotaUsd: clampFloat(k.quotaUsd, 0, 1e9, 0), usedUsd: clampFloat(k.usedUsd, 0, 1e9, 0),
        quotaTokens: clampInt(k.quotaTokens, 0, 1e15, 0), usedTokens: clampInt(k.usedTokens, 0, 1e15, 0),
        quotaRequests: clampInt(k.quotaRequests, 0, 1e12, 0), usedRequests: clampInt(k.usedRequests, 0, 1e12, 0),
        expiresAt: k.expiresAt || null, note: String(k.note || '').slice(0, 500),
        createdAt: k.createdAt || nowISO(), updatedAt: nowISO(), lastUsedAt: k.lastUsedAt || null,
      });
      nKeys++;
    }
    if (b.settings) await saveSiteSettings(env, b.settings);
    if (b.pricingOverrides && typeof b.pricingOverrides === 'object') await savePricingOverrides(env, b.pricingOverrides);
    invalidateProviders();
    return jsonResp(200, { ok: true, providers: nProv, keys: nKeys });
  }
  if (path === '/api/admin/cleanup' && method === 'POST') {
    await purgeOldLogs(env);
    invalidatePublicStats();
    return jsonResp(200, { ok: true });
  }
  /* ---------- playground status / manual auto-test sweep ---------- */
  if (path === '/api/admin/playground' && method === 'GET') {
    const site = await getSiteSettings(env);
    const { models, providers } = await playgroundFreeModels(env);
    return jsonResp(200, { ok: true, enabled: site.playgroundEnabled !== false, rpm: site.playgroundRpm || 6, models, providers });
  }
  if (path === '/api/admin/playground/test' && method === 'POST') {
    /* end-to-end check: chat through the public playground path */
    const { models } = await playgroundFreeModels(env);
    if (!models.length) return jsonResp(400, { ok: false, error: 'no_free_models' });
    const fake = new Request('http://internal/api/playground/chat', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': 'internal' },
      body: JSON.stringify({ model: models[0], messages: [{ role: 'user', content: 'ping' }] }),
    });
    const res = await proxyChat(fake, env, ctx, { ingest: 'openai', body: { model: models[0], messages: [{ role: 'user', content: 'ping' }] }, apiKey: { id: 'playground', name: 'Playground' } });
    const bodyText = await res.text();
    return jsonResp(200, { ok: res.ok, httpStatus: res.status, sample: bodyText.slice(0, 400), model: models[0] });
  }
  if (path === '/api/admin/health-check' && method === 'POST') {
    /* manual trigger of the automatic health-check sweep (same as cron) */
    const results = await autoTestSweep(env);
    return jsonResp(200, { ok: true, results });
  }
  if (path === '/api/admin/reset' && method === 'POST') {
    const b = await readBodyJson(request);
    if (b.scope === 'logs') {
      await env.DB.prepare('DELETE FROM logs').run();
      await env.DB.prepare('DELETE FROM usage_daily').run();
      invalidatePublicStats();
      return jsonResp(200, { ok: true });
    }
    if (b.scope === 'usage-only') {
      await env.DB.prepare('UPDATE apikeys SET used_usd = 0, used_tokens = 0, used_requests = 0').run();
      invalidateKeys();
      invalidatePublicStats();
      return jsonResp(200, { ok: true });
    }
    if (b.scope === 'everything') {
      await env.DB.prepare('DELETE FROM logs').run();
      await env.DB.prepare('DELETE FROM usage_daily').run();
      await env.DB.prepare('DELETE FROM apikeys').run();
      await env.DB.prepare('DELETE FROM providers').run();
      await env.DB.prepare("DELETE FROM settings WHERE k != 'schema_version'").run();
      invalidateProviders();
      invalidateKeys();
      invalidatePublicStats();
      invalidateSettings();
      return jsonResp(200, { ok: true });
    }
    return jsonResp(400, { ok: false, error: 'scope_required' });
  }

  return jsonResp(404, { ok: false, error: 'not_found' });
}


/* ================================================================
   Public API handlers (/v1, /v1beta, /openai, /anthropic, /gemini)
   ================================================================ */

async function handlePublicApi(request, env, ctx, path) {
  const method = request.method;
  if (method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS_HEADERS });
  if (method !== 'GET' && method !== 'POST') {
    return jsonResp(405, { error: { message: 'Method not allowed', type: 'invalid_request_error' } }, CORS_HEADERS);
  }

  /* strip compat prefixes */
  let p = path;
  for (const pre of ['/openai', '/anthropic', '/gemini']) {
    if (p === pre) p = '/';
    else if (p.startsWith(pre + '/')) p = p.slice(pre.length);
  }

  /* ---------- unauthenticated health probe ---------- */
  if (p === '/healthz' || path === '/healthz') {
    return jsonResp(200, { ok: true, app: APP_NAME, version: APP_VERSION }, CORS_HEADERS);
  }

  if (!env.DB) return jsonResp(503, { error: { message: 'Gateway not configured: D1 binding `DB` is missing.', type: 'gateway_error' } }, CORS_HEADERS);
  await initSchema(env);

  /* ---------- authenticate ---------- */
  const auth = await authApiRequest(request, env, { allowQuery: p.startsWith('/v1beta') });
  if (!auth.ok) return apiError(auth.status, auth.message, 'authentication_error');

  /* ---------- models list (openai style) ---------- */
  if (p === '/v1/models' || p === '/v1/models/') {
    const { list } = await buildModelsCatalog(env, auth.key);
    return jsonResp(200, { object: 'list', data: list.map(id => ({ id, object: 'model', created: 0, owned_by: 'api-panel' })) }, CORS_HEADERS);
  }
  /* ---------- models list (gemini style) ---------- */
  if (p === '/v1beta/models' || p === '/v1beta/models/') {
    const { list } = await buildModelsCatalog(env, auth.key);
    return jsonResp(200, { models: list.map(id => ({ name: 'models/' + id, displayName: id, supportedGenerationMethods: ['generateContent', 'streamGenerateContent', 'countTokens'] })) }, CORS_HEADERS);
  }

  /* ---------- read body once (JSON endpoints) ---------- */
  let body = null;
  const ct = request.headers.get('Content-Type') || '';

  /* gemini native paths */
  let gm = /^\/v1beta\/models\/([^:/]+):(generateContent|streamGenerateContent|countTokens)$/.exec(p);
  if (gm) {
    const model = decodeURIComponent(gm[1]);
    const op = gm[2];
    if (op === 'countTokens') {
      const plan = await buildAttemptPlan(env, model, 1);
      const gem = plan.find(a => a.provider.type === 'gemini');
      if (!gem) return apiError(400, 'countTokens is only supported for Gemini providers.', 'invalid_request_error');
      let j = {};
      try { j = await request.json(); } catch { }
      const base = gem.provider.baseUrl.endsWith('/v1beta') ? gem.provider.baseUrl : gem.provider.baseUrl + '/v1beta';
      const r = await callUpstream(`${base}/models/${encodeURIComponent(gem.upstreamModel)}:countTokens`, upstreamHeaders('gemini', gem.key.value), j, 30000);
      if (!r.ok) return apiError(502, 'upstream error', 'upstream_error');
      const out = await r.res.text();
      return new Response(out, { status: r.res.status, headers: withCors({ 'Content-Type': 'application/json' }) });
    }
    const lim = await checkKeyLimits(env, auth.key, model);
    if (!lim.ok) return apiError(lim.status, lim.message, 'rate_limit_error');
    try { body = await request.json(); } catch { body = {}; }
    body.model = model;
    body.stream = op === 'streamGenerateContent';
    return proxyChat(request, env, ctx, { ingest: 'gemini', body, apiKey: auth.key, model });
  }

  if (!p.startsWith('/v1/')) {
    return apiError(404, `Unknown endpoint: ${path}`, 'invalid_request_error');
  }
  const route = p.replace(/^\/v1\//, '').replace(/\/$/, '');

  /* ---------- JSON-body endpoints ---------- */
  if (route === 'chat/completions') {
    try { body = await request.json(); } catch { body = null; }
    if (!body || !body.model) return apiError(400, 'Request body must be JSON with a "model" field.', 'invalid_request_error');
    const lim = await checkKeyLimits(env, auth.key, String(body.model));
    if (!lim.ok) return apiError(lim.status, lim.message, 'rate_limit_error');
    return proxyChat(request, env, ctx, { ingest: 'openai', body, apiKey: auth.key });
  }
  if (route === 'messages') {
    try { body = await request.json(); } catch { body = null; }
    if (!body || !body.model) return apiError(400, 'Request body must be JSON with a "model" field.', 'invalid_request_error');
    const lim = await checkKeyLimits(env, auth.key, String(body.model));
    if (!lim.ok) return apiError(lim.status, lim.message, 'rate_limit_error');
    return proxyChat(request, env, ctx, { ingest: 'anthropic', body, apiKey: auth.key });
  }
  if (route === 'completions') {
    try { body = await request.json(); } catch { body = null; }
    if (!body || !body.model) return apiError(400, 'Request body must be JSON with a "model" field.', 'invalid_request_error');
    const lim = await checkKeyLimits(env, auth.key, String(body.model));
    if (!lim.ok) return apiError(lim.status, lim.message, 'rate_limit_error');
    return proxyPassthrough(request, env, ctx, { kind: 'completions', body, apiKey: auth.key });
  }
  if (route === 'responses') {
    try { body = await request.json(); } catch { body = null; }
    if (!body || !body.model) return apiError(400, 'Request body must be JSON with a "model" field.', 'invalid_request_error');
    const lim = await checkKeyLimits(env, auth.key, String(body.model));
    if (!lim.ok) return apiError(lim.status, lim.message, 'rate_limit_error');
    return proxyPassthrough(request, env, ctx, { kind: 'responses', body, apiKey: auth.key });
  }
  if (route === 'embeddings') {
    try { body = await request.json(); } catch { body = null; }
    if (!body || !body.model) return apiError(400, 'Request body must be JSON with a "model" field.', 'invalid_request_error');
    const lim = await checkKeyLimits(env, auth.key, String(body.model));
    if (!lim.ok) return apiError(lim.status, lim.message, 'rate_limit_error');
    return proxyEmbeddings(request, env, ctx, { body, apiKey: auth.key });
  }
  if (route === 'images/generations') {
    try { body = await request.json(); } catch { body = null; }
    if (!body || !body.model) return apiError(400, 'Request body must be JSON with a "model" field.', 'invalid_request_error');
    const lim = await checkKeyLimits(env, auth.key, String(body.model));
    if (!lim.ok) return apiError(lim.status, lim.message, 'rate_limit_error');
    return proxyPassthrough(request, env, ctx, { kind: 'images', body, apiKey: auth.key });
  }
  if (route === 'moderations') {
    try { body = await request.json(); } catch { body = null; }
    if (!body || !body.model) return apiError(400, 'Request body must be JSON with a "model" field.', 'invalid_request_error');
    return proxyPassthrough(request, env, ctx, { kind: 'moderations', body, apiKey: auth.key, model: String(body.model) });
  }

  /* ---------- raw-body endpoints (multipart / binary) ---------- */
  if (route === 'images/edits' || route === 'images/variations' ||
      route === 'audio/transcriptions' || route === 'audio/translations' || route === 'audio/speech') {
    /* read the raw body ONCE (fixes the double-read 400 on multipart):
       query param → JSON body (speech) → multipart form field */
    const rawBuf = await request.arrayBuffer().catch(() => null);
    let model = new URL(request.url).searchParams.get('model') || '';
    let rawBody = null;
    if (!model && route === 'audio/speech' && rawBuf) {
      try { rawBody = JSON.parse(new TextDecoder().decode(rawBuf)); model = String((rawBody && rawBody.model) || ''); } catch { model = ''; }
    }
    if (!model && rawBuf) {
      const fd = await new Response(rawBuf, { headers: { 'Content-Type': request.headers.get('Content-Type') || '' } }).formData().catch(() => null);
      if (fd && fd.get('model')) model = String(fd.get('model'));
    }
    if (!model) return apiError(400, 'Missing "model" (form field or query param required for routing).', 'invalid_request_error');
    const lim = await checkKeyLimits(env, auth.key, model);
    if (!lim.ok) return apiError(lim.status, lim.message, 'rate_limit_error');
    return proxyRawPassthrough(request, env, ctx, { kind: route, model, apiKey: auth.key, body: rawBody, rawBuf });
  }

  return apiError(404, `Unknown endpoint: ${path}`, 'invalid_request_error');
}

/* raw body passthrough (audio/images with multipart forms, speech synthesis) */
async function proxyRawPassthrough(request, env, ctx, opts) {
  const site = await getSiteSettings(env);
  const started = nowMs();
  let model = opts.model;
  let body = opts.body || null;

  /* smart swap — only for JSON bodies (multipart forms can't be safely
     rewritten); audio/speech is JSON so it participates in smart routing */
  let swapHdrs = {}, smartNote = '';
  if (body && body.model) {
    const smart = await applyEndpointSmartRouting(env, opts.kind, String(model), opts.apiKey);
    if (smart.error) return apiError(smart.status, smart.message, smart.code);
    if (smart.swap) {
      model = smart.model;
      body = { ...body, model };
      swapHdrs = smart.headers;
      smartNote = smart.swap.note;
    }
  }

  const plan = await buildAttemptPlan(env, model, clampInt(site.maxAttempts, 1, 6, 3));
  if (!plan.length) return apiError(404, `No enabled provider serves model "${model}".`, 'model_not_found');
  /* speech (JSON) gets the (possibly swapped) body; multipart forms are
     forwarded from the buffer that was read once in the caller */
  const buf = opts.kind === 'audio/speech' && body && body.model
    ? new TextEncoder().encode(JSON.stringify(body))
    : (opts.rawBuf !== undefined && opts.rawBuf !== null ? opts.rawBuf : await request.arrayBuffer().catch(() => null));
  if (!buf) return apiError(400, 'Empty request body.', 'invalid_request_error');
  const kindMap = { 'images/edits': 'images_edits', 'images/variations': 'images_edits', 'audio/transcriptions': 'transcriptions', 'audio/translations': 'translations', 'audio/speech': 'speech' };
  const kind = kindMap[opts.kind] || 'speech';
  let lastError = null, lastStatus = 502;
  for (const attempt of plan) {
    const engine = ENGINE_TYPES.has(attempt.provider.type) ? attempt.provider.type : 'openai';
    if (engine !== 'openai') { lastError = `this endpoint requires an OpenAI-compatible provider`; lastStatus = 400; continue; }
    const url = upstreamUrl('openai', attempt.provider.baseUrl, kind);
    const headers = upstreamHeaders('openai', attempt.key.value);
    headers['Content-Type'] = request.headers.get('Content-Type') || 'application/octet-stream';
    const t0 = nowMs();
    let res;
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), clampInt(site.upstreamTimeoutMs, 5000, 600000, 120000));
      res = await fetch(url, { method: 'POST', headers, body: buf, signal: ctrl.signal });
      clearTimeout(timer);
    } catch (e) {
      lastError = String((e && e.message) || e); lastStatus = 502;
      ctx.waitUntil(markKeyResult(env, attempt.provider.id, attempt.key.id, false, null));
      continue;
    }
    const latency = nowMs() - t0;
    if (!res.ok) {
      const errText = await res.text().catch(() => '');
      lastStatus = res.status; lastError = errText || `upstream ${res.status}`;
      ctx.waitUntil(markKeyResult(env, attempt.provider.id, attempt.key.id, false, null));
      if (RETRYABLE_STATUS.has(res.status)) continue;
      ctx.waitUntil(logRequest(env, opts.apiKey, model, attempt, { in: 0, out: 0 }, 0, latency, res.status, false, false, lastError, request, smartNote));
      return errorPassThrough(res.status, lastError, 'openai', 'application/json');
    }
    ctx.waitUntil(markKeyResult(env, attempt.provider.id, attempt.key.id, true, latency));
    const outBuf = await res.arrayBuffer();
    const inTok = kind === 'speech' ? estimateRequestTokens(opts) : 0;
    ctx.waitUntil(logRequest(env, opts.apiKey, model, attempt, { in: inTok, out: 0 }, 0, nowMs() - started, 200, true, false, '', request, smartNote));
    return new Response(outBuf, { status: 200, headers: withCors({ 'Content-Type': res.headers.get('Content-Type') || 'application/octet-stream', ...swapHdrs }) });
  }
  ctx.waitUntil(logRequest(env, opts.apiKey, model, null, { in: 0, out: 0 }, 0, nowMs() - started, lastStatus, false, false, lastError, request, smartNote));
  return errorPassThrough(lastStatus, lastError || 'no suitable provider', 'openai', 'application/json');
}


/* ================================================================
   Public site — playground (free models), public stats endpoints
   ================================================================
   The marketing site served at `/` shows a live playground (chat with
   free keyless models — no API key needed), a live status board,
   docs and tool cards. The playground only routes to FREE providers
   (keyless Pollinations / Cloudflare Workers AI) and is rate-limited
   per IP, so it can safely run on a public site. */

/* ---------- public stats (5-min isolate cache) ---------- */
async function publicStats(env) {
  const now = nowMs();
  if (MEM.statsCache.data && now - MEM.statsCache.at < 300000) return MEM.statsCache.data;
  const site = await getSiteSettings(env);
  const providers = await listProviders(env);
  const enabled = providers.filter(p => p.enabled && (p.keys || []).some(k => k.enabled !== false && k.value));
  const ids = new Set();
  const freeModels = new Set();
  const freeModelProviders = {};
  for (const p of enabled) {
    for (const m of p.models || []) {
      ids.add(m);
      if (isFreeProvider(p)) { freeModels.add(m); freeModelProviders[m] = p.name; }
    }
    for (const k of Object.keys(p.modelMapping || {})) {
      ids.add(k);
      if (isFreeProvider(p)) { freeModels.add(k); freeModelProviders[k] = p.name; }
    }
  }
  let requests = 0, tokens = 0;
  try {
    const row = await env.DB.prepare('SELECT COALESCE(SUM(requests),0) AS r, COALESCE(SUM(input_tokens + output_tokens),0) AS t FROM usage_daily').first();
    requests = (row && row.r) || 0; tokens = (row && row.t) || 0;
  } catch { /* fresh database */ }
  /* v2.1 — capability map + per-category counts for the public catalog */
  const modelCats = {};
  const catCounts = {};
  for (const id of ids) {
    const cat = categorizeModel(id);
    modelCats[id] = cat.caps;
    catCounts[cat.primary] = (catCounts[cat.primary] || 0) + 1;
  }
  /* v2.2 — public price list (USD per 1M tokens) so the catalog can show it */
  let modelPricing = {};
  try {
    const overrides = await getPricingOverrides(env);
    modelPricing = Object.fromEntries([...ids].map(id => {
      const p = lookupPrice(id, overrides);
      return [id, p ? { in: p.in || 0, out: p.out || 0 } : null];
    }));
  } catch { /* pricing is optional */ }
  /* live channel health board (only when enabled in settings) */
  const health = site.publicStatus === false ? [] : providers.filter(p => p.enabled).slice(0, 30).map(p => ({
    name: p.name,
    state: p.status === 'valid' ? 'ok' : p.status === 'invalid' ? 'down' : p.status === 'warn' ? 'degraded' : 'unknown',
    latencyMs: p.latencyMs || null,
    keys: (p.keys || []).filter(k => k.enabled !== false && k.value).length,
    models: (p.models || []).length + Object.keys(p.modelMapping || {}).length,
    free: isFreeProvider(p),
  }));
  const data = {
    ok: true, app: APP_NAME, version: APP_VERSION,
    models: ids.size,
    modelIds: [...ids].sort(),
    modelCats,
    catCounts,
    modelPricing,
    providers: enabled.length,
    requests, tokens,
    freeModels: [...freeModels].sort(),
    freeModelProviders,
    playground: { enabled: site.playgroundEnabled !== false, rpm: site.playgroundRpm || 6 },
    health,
    generatedAt: nowISO(),
  };
  MEM.statsCache = { at: now, data };
  return data;
}
function invalidatePublicStats() { MEM.statsCache = { at: 0, data: null }; }

/* ---------- playground helpers ---------- */
/* free models only (keyless providers); used for routing the playground */
async function playgroundFreeModels(env) {
  const providers = await listProviders(env);
  const out = new Set();
  const provName = {};
  for (const p of providers) {
    if (!p.enabled || !isFreeProvider(p)) continue;
    const hasKey = (p.keys || []).some(k => k.enabled !== false && k.value);
    if (!hasKey) continue;
    for (const m of p.models || []) { out.add(m); provName[m] = p.name; }
    for (const k of Object.keys(p.modelMapping || {})) { out.add(k); provName[k] = p.name; }
  }
  return { models: [...out].sort(), providers: provName };
}

function playgroundRateLimited(ip, rpm) {
  const now = nowMs();
  const e = MEM.pgLimiter.get(ip);
  if (!e || now > e.resetAt) {
    MEM.pgLimiter.set(ip, { n: 1, resetAt: now + 60 * 1000 });
    if (MEM.pgLimiter.size > 5000) MEM.pgLimiter.clear();
    return false;
  }
  if (e.n >= Math.max(1, rpm)) return true;
  e.n += 1;
  return false;
}

/* ---------- auto health-check sweep (cron + admin button) ---------- */
async function autoTestSweep(env) {
  await ensureAutoProviders(env);
  const providers = await listProviders(env);
  /* parallel sweep (4 at a time) — the whole auto-test finishes much
     faster, so the smart router gets fresh health data sooner */
  const results = await mapPool(providers, 4, async p => {
    if (!p.enabled) return { id: p.id, name: p.name, status: 'disabled', keyResults: [] };
    const r = await testProviderChannelSafe(env, p);
    let np = { ...p, status: r.status, latencyMs: (r.status === 'valid' || r.status === 'warn') ? r.latency : null, testedAt: nowISO() };
    if (r.keyResults && r.keyResults.length) {
      np.keys = p.keys.map(k => {
        const kr = r.keyResults.find(x => x.id === k.id);
        return kr ? { ...k, status: kr.status, lastLatency: kr.latency, failCount: kr.status === 'valid' ? 0 : (k.failCount || 0) } : k;
      });
    }
    await upsertProvider(env, { ...np, updatedAt: nowISO() });
    return { id: p.id, name: p.name, status: r.status, keyResults: r.keyResults || [] };
  });
  invalidateProviders();
  await setSetting(env, 'last_auto_test_at', nowISO());
  return results;
}

/* ---------- /api/public + /api/playground router ---------- */
async function handlePublicSiteApi(request, env, ctx, path) {
  if (path === '/api/public/stats' && request.method === 'GET') {
    await ensureAutoProviders(env);
    const data = await publicStats(env);
    return jsonResp(200, data, CORS_HEADERS);
  }

  /* ---------- playground (free models, no API key) ---------- */
  if (path === '/api/playground/models' && request.method === 'GET') {
    await ensureAutoProviders(env);
    const site = await getSiteSettings(env);
    const { models, providers } = await playgroundFreeModels(env);
    return jsonResp(200, { ok: true, enabled: site.playgroundEnabled !== false, rpm: site.playgroundRpm || 6, models, providers }, CORS_HEADERS);
  }
  if (path === '/api/playground/chat' && request.method === 'POST') {
    await initSchema(env);
    await ensureAutoProviders(env);
    const site = await getSiteSettings(env);
    if (site.playgroundEnabled === false) return apiError(403, 'The playground is disabled on this gateway.', 'playground_disabled');
    const ip = clientIp(request);
    if (playgroundRateLimited(ip, clampInt(site.playgroundRpm, 1, 60, 6))) {
      return apiError(429, `Playground rate limit reached (max ${site.playgroundRpm || 6} requests/minute). Please wait a moment.`, 'rate_limit_error');
    }
    let body;
    try { body = await request.json(); } catch { body = null; }
    if (!body || !body.model || !Array.isArray(body.messages) || !body.messages.length) {
      return apiError(400, 'Request body must be JSON with "model" and "messages".', 'invalid_request_error');
    }
    /* playground only allows models served by FREE (keyless) channels */
    const { models } = await playgroundFreeModels(env);
    if (!models.includes(String(body.model))) {
      return apiError(404, 'This playground only serves free models: ' + (models.slice(0, 12).join(', ') || '(none configured)'), 'model_not_found');
    }
    /* keep playground requests small */
    const trimmed = { ...body, messages: body.messages.slice(-12), model: String(body.model) };
    const pseudoKey = { id: 'playground', name: 'Playground', allowedModels: [] };
    return proxyChat(request, env, ctx, { ingest: 'openai', body: trimmed, apiKey: pseudoKey });
  }

  return jsonResp(404, { ok: false, error: 'not_found' }, CORS_HEADERS);
}



/* ============ embedded assets (generated at build time) ============ */
const ASSETS = {
  html: "<!doctype html>\n<html lang=\"fa\" dir=\"rtl\" data-theme=\"dark\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"robots\" content=\"noindex,nofollow\">\n<title>API Router — پنل مدیریت</title>\n<link rel=\"icon\" href=\"/_a/favicon.svg\">\n<style>\n@font-face{font-family:'Vazirmatn';src:url('/_a/vazirmatn.woff2') format('woff2-variations');font-weight:100 900;font-display:swap}\n@font-face{font-family:'JetBrains Mono';src:url('/_a/jetbrains.woff2') format('woff2-variations');font-weight:100 800;font-display:swap}\n</style>\n<link rel=\"stylesheet\" href=\"/_a/admin.css\">\n</head>\n<body>\n<div class=\"noise\"></div>\n\n<!-- login / setup overlay -->\n<div id=\"authOverlay\" class=\"auth-overlay\" hidden>\n  <div class=\"auth-card\">\n    <div class=\"auth-logo\" id=\"authLogo\"></div>\n    <h2 id=\"authTitle\"></h2>\n    <p class=\"auth-sub\" id=\"authSub\"></p>\n    <form class=\"auth-form\" id=\"authForm\">\n      <input type=\"password\" id=\"authPass\" class=\"input mono\" autocomplete=\"current-password\" dir=\"ltr\" placeholder=\"••••••••\" />\n      <div class=\"auth-error\" id=\"authError\" hidden></div>\n      <button class=\"btn primary block\" id=\"authBtn\" type=\"submit\"></button>\n    </form>\n  </div>\n</div>\n\n<div class=\"app\" id=\"appRoot\" hidden>\n  <aside class=\"sidebar glass\">\n    <div class=\"brand\">\n      <span class=\"brand-logo\" id=\"brandLogo\"></span>\n      <span class=\"brand-text\">\n        <span class=\"brand-name\" id=\"brandName\">API ROUTER</span>\n        <span class=\"brand-ver\" id=\"brandVer\"></span>\n      </span>\n    </div>\n    <nav class=\"nav\" id=\"nav\">\n      <button class=\"nav-item\" data-view=\"dashboard\"><span class=\"nav-ic\" data-icon=\"dashboard\"></span><span class=\"nav-label\" data-t=\"nav.dashboard\"></span><kbd class=\"nav-kbd\">1</kbd></button>\n      <button class=\"nav-item\" data-view=\"providers\"><span class=\"nav-ic\" data-icon=\"layers\"></span><span class=\"nav-label\" data-t=\"nav.providers\"></span><kbd class=\"nav-kbd\">2</kbd></button>\n      <button class=\"nav-item\" data-view=\"models\"><span class=\"nav-ic\" data-icon=\"model\"></span><span class=\"nav-label\" data-t=\"nav.models\"></span><kbd class=\"nav-kbd\">3</kbd></button>\n      <button class=\"nav-item\" data-view=\"keys\"><span class=\"nav-ic\" data-icon=\"keys\"></span><span class=\"nav-label\" data-t=\"nav.keys\"></span><kbd class=\"nav-kbd\">4</kbd></button>\n      <button class=\"nav-item\" data-view=\"logs\"><span class=\"nav-ic\" data-icon=\"list\"></span><span class=\"nav-label\" data-t=\"nav.logs\"></span><kbd class=\"nav-kbd\">5</kbd></button>\n      <button class=\"nav-item\" data-view=\"usage\"><span class=\"nav-ic\" data-icon=\"chart\"></span><span class=\"nav-label\" data-t=\"nav.usage\"></span><kbd class=\"nav-kbd\">6</kbd></button>\n      <button class=\"nav-item\" data-view=\"docs\"><span class=\"nav-ic\" data-icon=\"book\"></span><span class=\"nav-label\" data-t=\"nav.docs\"></span><kbd class=\"nav-kbd\">7</kbd></button>\n      <button class=\"nav-item\" data-view=\"workersai\"><span class=\"nav-ic\" data-icon=\"sparkle\"></span><span class=\"nav-label\" data-t=\"nav.workersai\"></span><kbd class=\"nav-kbd\">8</kbd></button>\n      <button class=\"nav-item\" data-view=\"settings\"><span class=\"nav-ic\" data-icon=\"settings\"></span><span class=\"nav-label\" data-t=\"nav.settings\"></span><kbd class=\"nav-kbd\">9</kbd></button>\n    </nav>\n    <div class=\"side-stats glass-soft\" id=\"sideStats\"></div>\n    <div class=\"side-foot\">\n      <button class=\"icon-btn\" id=\"btnTheme\" data-tip-key=\"tips.theme\"></button>\n      <button class=\"icon-btn\" id=\"btnLang\" data-tip-key=\"tips.lang\"></button>\n      <button class=\"icon-btn\" id=\"btnLogout\" data-tip-key=\"tips.logout\"></button>\n    </div>\n  </aside>\n\n  <header class=\"topbar glass\">\n    <button class=\"icon-btn tb-side\" id=\"btnSidebar\" data-tip-key=\"sidebar.collapse\"></button>\n    <div class=\"searchbox\">\n      <span class=\"search-ic\" data-icon=\"search\"></span>\n      <input type=\"text\" id=\"searchInput\" data-t-ph=\"search.placeholder\" autocomplete=\"off\" spellcheck=\"false\" />\n      <kbd class=\"search-kbd\">Ctrl K</kbd>\n    </div>\n    <div class=\"top-actions\">\n      <button class=\"icon-btn tb-bell\" id=\"btnBell\"></button>\n      <button class=\"icon-btn\" id=\"btnPalette\" data-tip-key=\"topbar.palette\"></button>\n      <button class=\"btn primary\" id=\"btnAdd\"><span data-icon=\"plus\"></span><span data-t=\"topbar.add\"></span></button>\n    </div>\n  </header>\n\n  <main class=\"main\" id=\"main\"></main>\n\n  <footer class=\"statusbar\">\n    <span class=\"st-item\"><span class=\"st-dot\" id=\"stDot\"></span><span id=\"stMode\"></span></span>\n    <span class=\"st-item st-grow\"></span>\n    <span class=\"st-item\" id=\"stCounts\"></span>\n    <span class=\"st-item\" id=\"stVer\"></span>\n  </footer>\n</div>\n\n<div id=\"modalRoot\"></div>\n<div id=\"paletteRoot\"></div>\n<div class=\"toasts\" id=\"toastRoot\"></div>\n\n<script src=\"/_a/admin.js\"></script>\n</body>\n</html>\n",
  css: "/* ============ API Router admin — print/letterpress design system ============\n   Aesthetic: aged paper + ink, offset hard shadows, square corners,\n   dotted rules, grain overlay, press-down buttons. Accent = spot ink. */\n*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}\n\n/* ---------- tokens ---------- */\n:root{\n  --font-ui:'Vazirmatn','Segoe UI',system-ui,sans-serif;\n  --font-mono:'JetBrains Mono','Cascadia Code',Consolas,monospace;\n  --r-xl:0;--r-lg:0;--r-md:0;--r-sm:0;\n  --tr:cubic-bezier(.22,.8,.3,1);\n  --accent:#6d5cff;\n  --accent-strong:color-mix(in oklab,var(--accent),#000 18%);\n  --accent-soft:color-mix(in oklab,var(--accent),transparent 84%);\n  --accent-softer:color-mix(in oklab,var(--accent),transparent 90%);\n  --accent-border:color-mix(in oklab,var(--accent),transparent 55%);\n  --on-accent:#fff;\n  --ok:#1f4d2b;--bad:#7c211a;--warn:#8a5a12;--idle:color-mix(in oklab,var(--ink),transparent 55%);\n  --ok-soft:color-mix(in oklab,var(--ok),transparent 88%);\n  --bad-soft:color-mix(in oklab,var(--bad),transparent 88%);\n  --warn-soft:color-mix(in oklab,var(--warn),transparent 88%);\n  --idle-soft:color-mix(in oklab,var(--ink),transparent 92%);\n  --sh-c:var(--ink);\n  --sh-card:var(--ink);\n  --shadow:6px 6px 0 var(--sh-card);\n  --shadow-sm:4px 4px 0 var(--sh-c);\n  --shadow-xs:3px 3px 0 var(--sh-c);\n  --ink:#15130f;--ink-soft:#3d3830;--ink-faint:#746d5f;\n  --paper:#eae4d6;--paper-2:#e0d9c8;--paper-3:#d4ccb8;\n}\nhtml[data-theme=\"dark\"]{\n  --paper:#131210;--paper-2:#1a1916;--paper-3:#23211c;\n  --ink:#e7e1d2;--ink-soft:#bdb5a5;--ink-faint:#8b8475;\n  --bad:#d47561;--ok:#7ec48e;--warn:#d9a441;\n  --bg:var(--paper);--panel:var(--paper);--panel-solid:var(--paper);\n  --card:var(--paper);--card-solid:var(--paper);\n  --raise:var(--paper-2);--raise-solid:var(--paper-2);\n  --border:var(--ink);--border-strong:var(--ink);\n  --text:var(--ink);--text2:var(--ink-soft);--text3:var(--ink-faint);\n  --input:var(--paper-2);\n  --sh-c:rgba(231,225,210,.28);\n  --sh-card:rgba(231,225,210,.22);\n  --glass-blur:none;\n  color-scheme:dark;\n}\nhtml[data-theme=\"light\"]{\n  --bg:var(--paper);\n  --panel:var(--paper);--panel-solid:var(--paper);\n  --card:var(--paper);--card-solid:var(--paper);\n  --raise:var(--paper-2);--raise-solid:var(--paper-2);\n  --border:var(--ink);--border-strong:var(--ink);\n  --text:var(--ink);--text2:var(--ink-soft);--text3:var(--ink-faint);\n  --input:var(--paper-2);\n  --glass-blur:none;\n  color-scheme:light;\n}\nhtml{font-size:16px}\nbody{\n  font-family:var(--font-ui);background-color:var(--paper);color:var(--ink);\n  background-image:\n    radial-gradient(circle at 18% 12%,rgba(0,0,0,.05),transparent 55%),\n    radial-gradient(circle at 82% 88%,rgba(0,0,0,.06),transparent 52%),\n    repeating-linear-gradient(0deg,rgba(0,0,0,.018) 0 1px,transparent 1px 3px);\n  line-height:1.8;font-size:.9375rem;min-height:100vh;overflow:hidden;\n  -webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility;\n}\nhtml[data-theme=\"dark\"] body{\n  background-image:\n    radial-gradient(circle at 18% 12%,rgba(255,255,255,.045),transparent 55%),\n    radial-gradient(circle at 82% 88%,rgba(255,255,255,.035),transparent 52%);\n}\ninput,select,textarea{font-family:inherit;color:inherit}\nbutton{font-family:inherit;color:inherit;background:none;border:none;cursor:pointer}\n:focus-visible{outline:2px solid var(--ink);outline-offset:2px}\n::selection{background:var(--ink);color:var(--paper)}\n[hidden]{display:none!important}\n\n/* ---------- paper grain ---------- */\n.noise{\n  position:fixed;inset:0;z-index:60;pointer-events:none;opacity:.3;mix-blend-mode:multiply;\n  background-image:url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='160' height='160'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.82' numOctaves='3' stitchTiles='stitch'/%3E%3CfeColorMatrix type='saturate' values='0'/%3E%3C/filter%3E%3Crect width='160' height='160' filter='url(%23n)' opacity='.55'/%3E%3C/svg%3E\");\n}\nhtml[data-theme=\"dark\"] .noise{mix-blend-mode:screen;opacity:.13}\n\n/* ============ layout ============ */\n.app{\n  display:grid;height:100vh;\n  grid-template-columns:250px 1fr;grid-template-rows:auto 1fr auto;\n  grid-template-areas:\"side top\" \"side main\" \"side status\";\n  border-top:3px solid var(--ink);\n}\n.glass{background:var(--panel)}\n.glass-soft{background:var(--raise)}\n\n/* sidebar — masthead */\n.sidebar{\n  grid-area:side;display:flex;flex-direction:column;gap:12px;padding:16px 14px 14px;\n  border:0 solid var(--ink);border-inline-end-width:1.5px;z-index:5;background:var(--paper);\n}\n.brand{display:flex;align-items:center;gap:11px;padding:8px 8px 12px;border-bottom:3px solid var(--ink);position:relative}\n.brand::after{content:\"\";position:absolute;bottom:-6px;left:8px;right:8px;height:1px;background:var(--ink);opacity:.6}\n.brand-logo{display:grid;place-items:center;width:40px;height:40px;flex:none;background:var(--ink);color:var(--paper);border:1.5px solid var(--ink)}\n.brand-logo svg{width:30px;height:30px;border-radius:8px}\n.brand-text{display:flex;flex-direction:column;line-height:1.1;min-width:0}\n.brand-name{\n  font-family:var(--font-mono);font-weight:700;font-size:1.22rem;letter-spacing:-.02em;\n  text-transform:uppercase;transform:scaleY(1.14);transform-origin:bottom;white-space:nowrap;\n}\n.brand-ver{\n  font-size:.6rem;color:var(--text3);font-family:var(--font-mono);letter-spacing:.14em;\n  border:1px solid var(--ink);align-self:flex-start;padding:0 5px;margin-top:4px;\n  text-transform:uppercase;background:var(--paper-2);\n}\n.nav{display:flex;flex-direction:column;gap:7px;padding-top:4px;overflow-y:auto}\n.nav-item{\n  display:flex;align-items:center;gap:11px;width:100%;\n  padding:9px 11px;position:relative;\n  border:1.5px solid var(--ink);background:var(--paper);color:var(--ink);\n  font-size:.88rem;font-weight:700;\n  box-shadow:var(--shadow-xs);\n  transition:box-shadow .2s var(--tr),background-color .2s,color .2s,transform .06s;\n}\n.nav-item:hover{background:var(--paper-2);box-shadow:4px 4px 0 0 var(--sh-c)}\n.nav-item:active{transform:translate3d(3px,3px,0);box-shadow:0 0 0 0 var(--sh-c);transition-duration:.05s}\n.nav-item.active,.nav-item.active:hover{background:var(--ink);color:var(--paper)}\n.nav-item.active::before{\n  content:\"\";position:absolute;inset-inline-end:8px;top:8px;width:6px;height:6px;\n  background:var(--accent);outline:1.5px solid var(--paper);\n}\n.nav-item.active .nav-kbd{border-color:var(--paper);color:var(--paper);opacity:.75}\n.nav-ic{display:grid;place-items:center;width:22px;height:22px;flex:none}\n.nav-ic svg,.btn svg{width:18px;height:18px}\n.nav-kbd{margin-inline-start:auto;font-family:var(--font-mono);font-size:.6rem;color:var(--text3);border:1px solid var(--ink);padding:1px 5px;background:var(--paper-2)}\n.nav-badge{\n  position:absolute;inset-inline-start:24px;top:5px;min-width:16px;height:16px;\n  background:var(--bad);color:#fff;font-size:.6rem;font-weight:800;\n  display:grid;place-items:center;padding:0 4px;box-shadow:0 0 0 2px var(--paper);\n  font-family:var(--font-mono);\n}\n.side-stats{\n  margin-top:auto;padding:11px 12px;display:flex;flex-direction:column;gap:8px;\n  font-size:.76rem;color:var(--text2);\n  background:var(--paper-2);border:1.5px solid var(--ink);box-shadow:var(--shadow-xs);\n}\n.side-stats .ss-row{display:flex;align-items:center;gap:8px}\n.side-stats .ss-row+.ss-row{border-top:1px dotted var(--ink);padding-top:7px}\n.side-stats .ss-num{font-weight:700;color:var(--ink);font-size:.84rem;margin-inline-start:auto;font-variant-numeric:tabular-nums;font-family:var(--font-mono)}\n.ss-dot{width:7px;height:7px;flex:none}\n.side-foot{display:flex;gap:7px;justify-content:space-around;padding-top:11px;border-top:1.5px solid var(--ink)}\n.icon-btn{\n  display:grid;place-items:center;width:34px;height:34px;\n  color:var(--ink);border:1.5px solid var(--ink);background:var(--paper);\n  box-shadow:2px 2px 0 0 var(--sh-c);\n  transition:box-shadow .18s var(--tr),background-color .18s,color .18s,transform .05s;\n}\n.icon-btn:hover{background:var(--ink);color:var(--paper);box-shadow:3px 3px 0 0 var(--sh-c)}\n.icon-btn:active{transform:translate3d(2px,2px,0);box-shadow:0 0 0 0 var(--sh-c);transition-duration:.05s}\n.icon-btn svg{width:17px;height:17px}\n.tb-bell{position:relative}\n.bell-badge{\n  position:absolute;top:-6px;inset-inline-end:-6px;min-width:17px;height:17px;\n  background:var(--bad);color:#fff;font-size:.62rem;font-weight:800;\n  display:grid;place-items:center;padding:0 4px;box-shadow:0 0 0 2px var(--paper);\n  font-family:var(--font-mono);\n}\n\n/* topbar */\n.topbar{\n  grid-area:top;display:flex;align-items:center;gap:12px;padding:10px 18px;\n  border:0 solid var(--ink);border-bottom-width:1.5px;z-index:4;min-width:0;flex-wrap:wrap;\n  background:var(--paper);\n}\n.searchbox{\n  display:flex;align-items:center;gap:9px;flex:1;max-width:560px;\n  background:var(--paper-2);border:1.5px solid var(--ink);\n  padding:0 12px;height:38px;\n  box-shadow:inset 2px 2px rgba(0,0,0,.07);\n  transition:box-shadow .18s var(--tr),background-color .18s;\n}\nhtml[data-theme=\"dark\"] .searchbox{box-shadow:inset 2px 2px rgba(0,0,0,.3)}\n.searchbox:focus-within{background:var(--paper);box-shadow:var(--shadow-sm)}\n.search-ic{display:grid;place-items:center;color:var(--text3)}\n.search-ic svg{width:16px;height:16px}\n.searchbox input{flex:1;background:none;border:none;outline:none;font-size:.88rem;min-width:0;color:var(--ink)}\n.searchbox input::placeholder{color:var(--text3)}\n.search-kbd{font-family:var(--font-mono);font-size:.6rem;color:var(--text3);border:1px solid var(--ink);padding:1px 5px;white-space:nowrap;background:var(--paper)}\n.top-actions{display:flex;gap:9px;margin-inline-start:auto;flex-wrap:wrap;align-items:center}\n\n.main{grid-area:main;overflow-y:auto;overflow-x:hidden;padding:22px 26px 44px;scroll-behavior:smooth;min-width:0}\n.statusbar{\n  grid-area:status;display:flex;align-items:center;gap:16px;min-width:0;\n  padding:6px 20px;border-top:1.5px solid var(--ink);\n  background:var(--paper-2);\n  font-size:.66rem;color:var(--text3);font-family:var(--font-mono);\n  letter-spacing:.1em;text-transform:uppercase;\n}\n.st-item{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}\n.st-grow{flex:1}\n.st-dot{width:7px;height:7px;background:var(--ok);border-radius:50%}\n\n/* ============ buttons ============ */\n.btn{\n  display:inline-flex;align-items:center;gap:8px;height:38px;padding:0 15px;\n  border:1.5px solid var(--ink);background:var(--paper);color:var(--ink);\n  font-size:.84rem;font-weight:700;white-space:nowrap;\n  box-shadow:3px 3px 0 0 var(--sh-c);\n  transition:box-shadow .2s var(--tr),background-color .2s,color .2s,transform .05s;\n}\n.btn:hover:not(:disabled){background:var(--paper-2);box-shadow:4px 4px 0 0 var(--sh-c)}\n.btn:active:not(:disabled){transform:translate3d(3px,3px,0);box-shadow:0 0 0 0 var(--sh-c);transition-duration:.05s}\n.btn.primary{background:var(--accent);color:var(--on-accent)}\n.btn.primary:hover:not(:disabled){background:var(--accent-strong);color:var(--on-accent)}\n.btn.danger{border-color:var(--bad);color:var(--bad)}\n.btn.danger:hover:not(:disabled){background:var(--bad-soft);color:var(--bad);box-shadow:4px 4px 0 0 var(--sh-c)}\n.btn.ghost{background:var(--paper-2)}\n.btn.sm{height:30px;padding:0 11px;font-size:.74rem;box-shadow:2px 2px 0 0 var(--sh-c)}\n.btn.sm:hover:not(:disabled){box-shadow:3px 3px 0 0 var(--sh-c)}\n.btn.sm:active:not(:disabled){transform:translate3d(2px,2px,0)}\n.btn.sm svg{width:14px;height:14px}\n.btn.block{width:100%;justify-content:center}\n.btn:disabled{opacity:.5;cursor:not-allowed;transform:none;box-shadow:3px 3px 0 0 var(--sh-c)}\n.btn .spin{animation:rot 1s linear infinite}\n@keyframes rot{to{transform:rotate(360deg)}}\n@keyframes pulse{50%{opacity:.35}}\n\n/* ============ inputs ============ */\n.input,select.input,textarea.input{\n  width:100%;height:38px;padding:0 12px;\n  background:var(--paper-2);border:1.5px solid var(--ink);color:var(--ink);\n  font-size:.88rem;outline:none;\n  box-shadow:inset 2px 2px rgba(0,0,0,.07);\n  transition:box-shadow .16s var(--tr),background-color .16s;\n}\nhtml[data-theme=\"dark\"] .input,html[data-theme=\"dark\"] select.input,html[data-theme=\"dark\"] textarea.input{box-shadow:inset 2px 2px rgba(0,0,0,.3)}\n.input:focus,select.input:focus,textarea.input:focus{background:var(--paper);box-shadow:var(--shadow-sm)}\ntextarea.input{height:auto;min-height:84px;padding:9px 12px;resize:vertical;line-height:1.65}\n.input.mono{font-family:var(--font-mono);font-size:.82rem;direction:ltr;text-align:left}\n.field-label{display:flex;align-items:center;gap:6px;font-size:.78rem;font-weight:700;color:var(--text2);margin-bottom:6px}\n.field-label svg{color:var(--text3)}\n.field-hint{font-size:.72rem;color:var(--text3);margin-top:6px;line-height:1.65;border-inline-start:2px solid var(--text3);padding-inline-start:8px}\n.form-row{display:grid;grid-template-columns:1fr 1fr;gap:14px}\n.form-row3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:14px}\n.form-group{margin-bottom:15px}\n.check-row{display:flex;align-items:center;gap:9px;font-size:.83rem;color:var(--text2);cursor:pointer;user-select:none}\ninput[type=\"checkbox\"]{accent-color:var(--ink);width:15px;height:15px;cursor:pointer}\nselect.input{\n  appearance:none;cursor:pointer;\n  background-image:url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' viewBox='0 0 24 24' fill='none' stroke='%23746d5f' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='m6 9 6 6 6-6'/%3E%3C/svg%3E\");\n  background-repeat:no-repeat;background-position:left 12px center;padding-inline-end:13px;\n}\nhtml[dir=\"rtl\"] select.input{background-position:right 12px center;padding-inline-end:13px;padding-inline-start:30px}\nhtml[dir=\"ltr\"] select.input{padding-inline-start:30px}\n\n/* ============ view scaffolding ============ */\n.view{animation:viewin .3s var(--tr)}\n@keyframes viewin{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}\n.view-head{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;margin-bottom:20px;flex-wrap:wrap}\n.view-title{font-size:1.42rem;font-weight:800;letter-spacing:-.2px;display:flex;align-items:center;gap:12px}\n.view-title::before{content:\"\";width:26px;height:3px;background:var(--ink);flex:none}\n.view-sub{color:var(--text3);font-size:.8rem;margin-top:3px}\n\n/* ============ dashboard ============ */\n.dash-hero{display:flex;align-items:center;gap:18px;flex-wrap:wrap;margin-bottom:22px}\n.dash-greet{font-size:1.6rem;font-weight:800;letter-spacing:-.3px}\n.dash-date{color:var(--text3);font-size:.8rem;margin-top:2px;font-family:var(--font-mono);letter-spacing:.06em}\n.dash-range{margin-inline-start:auto;display:flex;gap:0;border:1.5px solid var(--ink);background:var(--paper)}\n.dash-range button{padding:7px 14px;font-size:.76rem;font-weight:700;color:var(--text2);border-inline-start:1px solid var(--ink)}\n.dash-range button:first-child{border-inline-start:none}\n.dash-range button.on{background:var(--ink);color:var(--paper)}\n.stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(168px,1fr));gap:12px;margin-bottom:20px}\n.stat-card{background:var(--paper-2);border:1px solid var(--ink);padding:14px 16px;position:relative;box-shadow:var(--shadow-xs);transition:box-shadow .2s var(--tr)}\n.stat-card:hover{box-shadow:4px 4px 0 0 var(--sh-c)}\n.stat-card .sc-ic{display:grid;place-items:center;width:32px;height:32px;border:1px solid var(--ink);background:var(--paper);margin-bottom:10px}\n.stat-card .sc-ic svg{width:16px;height:16px}\n.stat-card .sc-val{font-size:1.55rem;font-weight:800;font-variant-numeric:tabular-nums;line-height:1.1;font-family:var(--font-mono)}\n.stat-card .sc-label{font-size:.72rem;color:var(--text3);margin-top:3px;font-weight:700}\n.dash-grid{display:grid;grid-template-columns:1.5fr 1fr;gap:14px;align-items:start}\n.dash-col{display:flex;flex-direction:column;gap:14px;min-width:0}\n\n/* panel — print card */\n.panel{background:var(--paper);border:1.5px solid var(--ink);box-shadow:var(--shadow);position:relative}\n.panel::after{content:\"\";position:absolute;inset:5px;border:1px dotted var(--ink);opacity:.24;pointer-events:none}\n.panel>*{position:relative;z-index:1}\n.panel-head{display:flex;align-items:center;gap:10px;padding:12px 16px;border-bottom:1.5px solid var(--ink);font-weight:700;font-size:.85rem;letter-spacing:.02em}\n.panel-head svg{width:16px;height:16px;color:var(--text3)}\n.panel-body{padding:8px 18px 16px}\n.quick-grid{display:grid;grid-template-columns:1fr 1fr;gap:10px;padding:16px 18px}\n.quick-btn{display:flex;flex-direction:column;align-items:center;gap:8px;justify-content:center;min-height:88px;border:1.5px dashed var(--ink);background:var(--paper);color:var(--text2);font-size:.82rem;font-weight:700;transition:all .18s var(--tr)}\n.quick-btn:hover{border-style:solid;background:var(--paper-2);color:var(--ink)}\n.quick-btn svg{width:21px;height:21px;color:var(--accent)}\n\n/* chart frame */\n.chart-frame{position:relative;height:210px;padding:10px 8px 0}\n.chart-frame canvas{width:100%;height:100%;display:block}\n.chart-legend{display:flex;gap:14px;flex-wrap:wrap;padding:4px 16px 12px;font-size:.7rem;color:var(--text2)}\n.chart-legend .cl{display:inline-flex;align-items:center;gap:6px}\n.chart-legend .ss-dot{border:1px solid var(--ink)}\n\n/* ============ tables ============ */\n.table-wrap{overflow-x:auto;margin:0 -18px;padding:0 18px}\ntable.tbl{width:100%;border-collapse:collapse;font-size:.8rem;min-width:640px}\n.tbl th{\n  text-align:start;font-size:.68rem;text-transform:uppercase;letter-spacing:.06em;\n  color:var(--text2);font-weight:800;padding:8px 10px;border-bottom:2px solid var(--ink);\n  white-space:nowrap;font-family:var(--font-mono);\n}\n.tbl td{padding:8px 10px;border-bottom:1px dotted var(--ink);vertical-align:middle;color:var(--text2)}\n.tbl tr:hover td{background:color-mix(in oklab,var(--paper-2) 55%,transparent)}\n.tbl .td-mono{font-family:var(--font-mono);font-size:.74rem;direction:ltr;text-align:left;white-space:nowrap}\n.tbl .td-strong{color:var(--ink);font-weight:700}\n.tbl .num{font-family:var(--font-mono);font-variant-numeric:tabular-nums;white-space:nowrap;direction:ltr;text-align:left}\n.tbl .td-actions{white-space:nowrap;text-align:end}\n.tbl .err-txt{color:var(--bad);font-size:.72rem;font-family:var(--font-mono);direction:ltr;text-align:left;max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n\n/* badges & chips */\n.badge{display:inline-flex;align-items:center;gap:5px;padding:1px 9px;font-size:.66rem;font-weight:700;border:1px solid var(--ink);font-family:var(--font-mono);letter-spacing:.02em}\n.badge.acc{background:var(--accent);color:var(--on-accent)}\n.badge.ok{color:var(--ok);border-color:var(--ok);background:var(--ok-soft)}\n.badge.bad{color:var(--bad);border-color:var(--bad);background:var(--bad-soft)}\n.badge.warn{color:var(--warn);border-color:var(--warn);background:var(--warn-soft)}\n.badge.idle{color:var(--text3);border-color:var(--text3)}\n.badge.mono{direction:ltr}\n.chipbar{display:flex;gap:7px;flex-wrap:wrap}\n.chip{display:inline-flex;align-items:center;gap:7px;height:31px;padding:0 11px;border:1px solid var(--ink);background:var(--paper);color:var(--ink);font-size:.76rem;font-weight:700;transition:background-color .15s,color .15s}\n.chip:hover{background:var(--paper-2)}\n.chip.on{background:var(--ink);color:var(--paper)}\n.chip .c-n{font-family:var(--font-mono);font-size:.64rem;opacity:.75}\n\n/* provider accordion */\n.provider{margin-bottom:15px}\n.prov-head{\n  display:flex;align-items:center;gap:11px;flex-wrap:wrap;cursor:pointer;\n  background:var(--paper);border:1.5px solid var(--ink);\n  padding:10px 13px;box-shadow:var(--shadow-xs);\n  transition:box-shadow .2s var(--tr),background-color .15s;user-select:none;\n}\n.prov-head:hover{box-shadow:4px 4px 0 0 var(--sh-c)}\n.provider-mark{display:grid;place-items:center;width:38px;height:38px;border:1.5px solid var(--ink);background:var(--paper-2);flex:none}\n.provider-mark svg{width:23px;height:23px}\n.prov-chev{display:grid;place-items:center;width:24px;height:24px;color:var(--text3);flex:none;transition:transform .25s var(--tr)}\n.provider.collapsed .prov-chev{transform:rotate(-90deg)}\nhtml[dir=\"ltr\"] .provider.collapsed .prov-chev{transform:rotate(90deg)}\n.prov-info{min-width:0;flex:1;display:flex;flex-direction:column;gap:2px}\n.prov-line{display:flex;align-items:center;gap:8px;flex-wrap:wrap}\n.provider-name{font-weight:800;font-size:.96rem}\n.provider-url{display:inline-flex;align-items:center;gap:7px;color:var(--text3);font-size:.7rem;font-family:var(--font-mono);direction:ltr;max-width:100%;overflow:hidden;width:fit-content;padding:1px 6px;border:1px dotted var(--text3);transition:all .15s;background:transparent}\n.provider-url:hover{color:var(--ink);border-color:var(--ink);border-style:solid;background:var(--paper-2)}\n.provider-url .pu-txt{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:38ch}\n.pm-badge{display:inline-flex;align-items:center;gap:4px;font-size:.66rem;font-weight:700;color:var(--text2);background:var(--paper-2);border:1px solid var(--ink);padding:1px 7px;font-family:var(--font-mono);letter-spacing:.02em}\n.prov-acts{display:flex;gap:5px;flex-wrap:wrap}\n.keys-wrap{display:grid;grid-template-rows:1fr;transition:grid-template-rows .28s var(--tr)}\n.provider.collapsed .keys-wrap{grid-template-rows:0fr}\n.keys-inner{min-height:0;overflow:hidden;display:flex;flex-direction:column;gap:8px;padding:9px 10px 4px}\n.provider.collapsed .keys-inner{padding-block:0}\n\n/* key row */\n.keyrow{background:var(--paper-2);border:1px solid var(--ink);overflow:hidden;transition:box-shadow .2s var(--tr),background-color .2s;animation:cardin .3s var(--tr) backwards}\n.keyrow:hover{box-shadow:var(--shadow-xs)}\n@keyframes cardin{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}\n.kr-main{display:flex;align-items:center;gap:9px;padding:7px 11px;cursor:pointer;min-height:44px;color:var(--ink);position:relative;user-select:none;flex-wrap:wrap}\n.kr-main:hover{background:color-mix(in oklab,var(--paper) 55%,var(--paper-2))}\n.status-dot{width:9px;height:9px;flex:none;position:relative}\n.status-dot.valid{background:var(--ok)}\n.status-dot.invalid{background:var(--bad)}\n.status-dot.warn{background:var(--warn)}\n.status-dot.unknown{background:var(--idle);outline:1.5px solid var(--paper-2)}\n.kr-label{font-weight:700;font-size:.86rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:16ch}\n.kr-secret{flex:1;min-width:7ch;font-family:var(--font-mono);font-size:.74rem;color:var(--text3);direction:ltr;text-align:left;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.kr-secret.revealed{color:var(--ink)}\n.kr-chip{display:inline-flex;align-items:center;gap:5px;height:25px;padding:0 8px;flex:none;border:1px solid var(--ink);background:var(--paper);font-size:.64rem;font-weight:700;color:var(--text2);font-family:var(--font-mono);box-shadow:2px 2px 0 0 var(--sh-c);transition:all .15s}\n.kr-chip:hover{background:var(--ink);color:var(--paper);box-shadow:3px 3px 0 0 var(--sh-c)}\n.kr-chip:active{transform:translate3d(2px,2px,0);box-shadow:0 0 0 0 var(--sh-c)}\n.kr-chip svg{width:10px;height:10px}\n.kr-btn{display:grid;place-items:center;width:27px;height:27px;flex:none;color:var(--ink);transition:box-shadow .15s var(--tr),background-color .15s,color .15s,transform .05s;border:1px solid var(--ink);background:var(--paper);box-shadow:2px 2px 0 0 var(--sh-c)}\n.kr-btn:hover{background:var(--ink);color:var(--paper);box-shadow:3px 3px 0 0 var(--sh-c)}\n.kr-btn:active{transform:translate3d(2px,2px,0);box-shadow:0 0 0 0 var(--sh-c);transition-duration:.04s}\n.kr-btn svg{width:13px;height:13px}\n.kr-btn.testing svg{animation:rot 1s linear infinite}\n.kr-btn.copied{background:var(--ok);color:var(--paper);border-color:var(--ok)}\n.kr-btn.danger:hover{background:var(--bad);color:#fff;border-color:var(--bad)}\n\n/* usage bars */\n.usage-row{display:flex;align-items:center;gap:10px;padding:9px 11px;background:var(--paper-2);border:1px solid var(--ink)}\n.usage-bar{flex:1;height:10px;border:1px solid var(--ink);background:var(--paper);padding:1px;overflow:hidden;min-width:90px}\n.usage-bar i{display:block;height:100%;transition:width .5s var(--tr)}\n.usage-bar.ok i{background:var(--ok)}\n.usage-bar.warn i{background:var(--warn)}\n.usage-bar.bad i{background:var(--bad)}\n.usage-row .ur-txt{font-size:.7rem;color:var(--text2);white-space:nowrap;font-variant-numeric:tabular-nums}\n.usage-row .ur-txt b{color:var(--ink);font-family:var(--font-mono)}\n.mini-usage{position:relative;width:60px;height:9px;border:1px solid var(--ink);background:var(--paper);padding:1px;overflow:hidden;flex:none}\n.mini-usage i{display:block;height:100%}\n.mini-usage.ok i{background:var(--ok)}\n.mini-usage.warn i{background:var(--warn)}\n.mini-usage.bad i{background:var(--bad)}\n\n/* empty states */\n.empty-state{display:flex;flex-direction:column;align-items:center;text-align:center;padding:64px 24px;gap:6px;animation:viewin .35s var(--tr)}\n.empty-state .es-art{margin-bottom:18px;color:var(--text3)}\n.empty-state h2{font-size:1.3rem;font-weight:800}\n.empty-state p{color:var(--text3);font-size:.84rem;max-width:46ch}\n.empty-state .es-acts{display:flex;gap:10px;margin-top:20px;flex-wrap:wrap;justify-content:center}\n.empty-keys{display:flex;flex-direction:column;align-items:center;gap:6px;border:1.5px dashed var(--ink);padding:24px;color:var(--text3);font-size:.82rem;transition:all .18s var(--tr);cursor:pointer;background:var(--paper)}\n.empty-keys:hover{border-color:var(--ink);border-style:solid;color:var(--ink);background:var(--paper-2)}\n.empty-keys svg{width:22px;height:22px;color:var(--ink);margin-bottom:6px}\n\n/* modals */\n.modal-backdrop{position:fixed;inset:0;z-index:100;display:flex;align-items:center;justify-content:center;background:rgba(10,9,7,.72);padding:22px;animation:fadein .2s var(--tr)}\n@keyframes fadein{from{opacity:0}}\n.modal{width:100%;max-width:540px;max-height:min(88vh,860px);overflow-y:auto;background:var(--paper);border:2px solid var(--ink);box-shadow:7px 7px 0 var(--sh-c);animation:popin .24s var(--tr)}\n.modal.wide{max-width:680px}\n@keyframes popin{from{opacity:0;transform:scale(.96) translateY(12px)}}\n.modal-head{display:flex;align-items:center;gap:11px;padding:18px 22px 14px;border-bottom:1.5px solid var(--ink);margin:0 0 16px}\n.modal-head .mh-ic{display:grid;place-items:center;width:36px;height:36px;border:1.5px solid var(--ink);background:var(--paper-2);color:var(--ink);flex:none}\n.modal-head .mh-ic svg{width:18px;height:18px}\n.modal-title{font-size:1.02rem;font-weight:800}\n.modal-sub{font-size:.72rem;color:var(--text3)}\n.modal-x{margin-inline-start:auto;width:30px;height:30px;box-shadow:2px 2px 0 0 var(--sh-c)}\n.modal-body{padding:0 22px}\n.modal-acts{display:flex;gap:10px;justify-content:flex-end;padding:16px 22px 20px;flex-wrap:wrap}\n.modal-acts .spacer{flex:1}\n\n.preset-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(88px,1fr));gap:8px;margin-bottom:16px}\n.preset-tile{display:flex;flex-direction:column;align-items:center;gap:7px;padding:11px 6px;border:1px solid var(--ink);background:var(--paper-2);font-size:.7rem;font-weight:700;color:var(--text2);transition:all .15s var(--tr)}\n.preset-tile:hover{color:var(--ink);background:var(--paper)}\n.preset-tile.on{border:1.5px solid var(--accent);background:var(--accent-softer);color:var(--ink);box-shadow:var(--shadow-xs)}\n.preset-tile svg{width:19px;height:19px}\n\n/* confirm */\n.confirm-ic{display:grid;place-items:center;width:52px;height:52px;margin:0 auto 14px;border:1.5px solid var(--bad);color:var(--bad);background:var(--paper-2)}\n.confirm-ic svg{width:23px;height:23px}\n.confirm-text{text-align:center;color:var(--text2);font-size:.88rem;line-height:1.75}\n.confirm-text b{color:var(--ink)}\n\n/* toasts */\n.toasts{position:fixed;bottom:22px;inset-inline-start:22px;z-index:300;display:flex;flex-direction:column-reverse;gap:10px;max-width:min(88vw,380px)}\n.toast{display:flex;align-items:center;gap:11px;padding:11px 14px;background:var(--ink);color:var(--paper);border:2px solid var(--ink);box-shadow:var(--shadow-sm);font-size:.82rem;font-weight:700;animation:toastin .3s var(--tr)}\n.toast.out{animation:toastout .25s var(--tr) forwards}\n@keyframes toastin{from{opacity:0;transform:translateY(14px)}}\n@keyframes toastout{to{opacity:0;transform:translateY(8px)}}\n.toast .t-ic{display:grid;place-items:center;width:25px;height:25px;border:1px solid var(--paper);flex:none}\n.toast .t-ic svg{width:13px;height:13px}\n.toast.ok .t-ic{color:var(--ok)}\n.toast.bad .t-ic{color:var(--bad)}\n.toast.info .t-ic{color:var(--accent)}\n.toast .t-txt{white-space:pre-line}\n.toast .t-x{display:grid;place-items:center;width:21px;height:21px;color:color-mix(in oklab,var(--paper),transparent 35%)}\n.toast .t-x:hover{color:var(--paper)}\n\n/* palette */\n.palette-backdrop{position:fixed;inset:0;z-index:200;display:flex;justify-content:center;padding-top:12vh;background:rgba(10,9,7,.55);animation:fadein .15s}\n.palette{width:min(92vw,560px);height:fit-content;max-height:62vh;display:flex;flex-direction:column;background:var(--paper);border:2px solid var(--ink);box-shadow:var(--shadow);overflow:hidden;animation:popin .2s var(--tr)}\n.palette-input{display:flex;align-items:center;gap:10px;padding:13px 15px;border-bottom:1.5px solid var(--ink)}\n.palette-input svg{width:16px;height:16px;color:var(--text3)}\n.palette-input input{flex:1;background:none;border:none;outline:none;font-size:.95rem;color:var(--ink)}\n.palette-list{overflow-y:auto;padding:7px}\n.pi{display:flex;align-items:center;gap:11px;padding:9px 11px;font-size:.84rem;color:var(--text2);cursor:pointer}\n.pi .pi-ic{display:grid;place-items:center;width:27px;height:27px;border:1px solid var(--ink);background:var(--paper-2);flex:none}\n.pi .pi-ic svg{width:13px;height:13px}\n.pi b{color:var(--ink);font-weight:600}\n.pi small{color:var(--text3);font-size:.7rem;margin-inline-start:auto;white-space:nowrap}\n.pi.sel{background:var(--ink);color:var(--paper)}\n.pi.sel b{color:var(--paper)}\n.pi.sel .pi-ic{background:var(--paper);color:var(--ink)}\n.pi .pi-hint{font-family:var(--font-mono);font-size:.62rem;color:var(--text3);border:1px solid currentColor;padding:1px 6px}\n.pi.sel .pi-hint{color:var(--paper)}\n.palette-empty{padding:26px;text-align:center;color:var(--text3);font-size:.82rem}\n\n/* login / setup overlay */\n.auth-overlay{position:fixed;inset:0;z-index:500;display:flex;align-items:center;justify-content:center;background:rgba(10,9,7,.72)}\n.auth-card{border:2px solid var(--ink);padding:34px 36px;width:min(92vw,400px);display:flex;flex-direction:column;align-items:center;text-align:center;background:var(--paper);box-shadow:7px 7px 0 var(--sh-c);position:relative}\n.auth-card::after{content:\"\";position:absolute;inset:6px;border:1px dotted var(--ink);opacity:.24;pointer-events:none}\n.auth-card>*{position:relative}\n.auth-logo{margin-bottom:14px}\n.auth-logo svg{width:52px;height:52px;border-radius:12px}\n.auth-card h2{font-size:1.18rem;font-weight:800}\n.auth-sub{color:var(--text3);font-size:.78rem;margin:6px 0 20px;line-height:1.75;max-width:34ch}\n.auth-form{width:100%;display:flex;flex-direction:column;gap:12px}\n.auth-error{color:var(--bad);font-size:.76rem;background:repeating-linear-gradient(45deg,transparent 0 6px,color-mix(in oklab,var(--bad),transparent 93%) 6px 12px);border:1.5px solid var(--bad);padding:8px 12px}\n.shake{animation:shake .4s}\n@keyframes shake{20%,60%{transform:translateX(-7px)}40%,80%{transform:translateX(7px)}}\n\n/* notifications panel */\n.notif-banner{display:flex;align-items:center;gap:12px;width:100%;margin-bottom:14px;border:1.5px solid var(--ink);border-inline-start:8px solid var(--ink);background:repeating-linear-gradient(135deg,transparent 0 9px,rgba(0,0,0,.03) 9px 18px),var(--paper-2);padding:12px 15px;color:var(--text2);font-weight:700;font-size:.86rem;transition:box-shadow .18s var(--tr),background-color .18s;box-shadow:var(--shadow-xs)}\nhtml[data-theme=\"dark\"] .notif-banner{background:repeating-linear-gradient(135deg,transparent 0 9px,rgba(255,255,255,.025) 9px 18px),var(--paper-2)}\n.notif-banner:hover{box-shadow:var(--shadow-sm);background-color:var(--paper-3)}\n.notif-banner.warn{border-inline-start-color:var(--warn)}\n.notif-banner.bad{border-inline-start-color:var(--bad)}\n.notif-banner .nb-ic{display:grid;place-items:center;width:34px;height:34px;border:1px solid var(--ink);background:var(--paper);color:var(--ink);flex:none}\n.notif-banner .nb-ic svg{width:17px;height:17px}\n.notif-banner .nb-act{margin-inline-start:auto;flex:none}\n\n/* code blocks (docs) */\n.code-block{position:relative;background:color-mix(in oklab,var(--ink),#000 30%);color:#e8e3d5;border:1.5px solid var(--ink);box-shadow:var(--shadow-xs);margin:10px 0;direction:ltr;text-align:left;overflow:hidden}\n.code-block pre{padding:14px 16px;overflow-x:auto;font-family:var(--font-mono);font-size:.76rem;line-height:1.7;white-space:pre}\n.code-block .cb-copy{position:absolute;top:8px;right:8px;width:28px;height:28px;display:grid;place-items:center;border:1px solid #e8e3d5;color:#e8e3d5;background:transparent;transition:all .15s}\n.code-block .cb-copy:hover{background:#e8e3d5;color:var(--ink)}\n.code-block .cb-copy svg{width:13px;height:13px}\n.code-block .cb-copy.copied{background:var(--ok);border-color:var(--ok);color:#fff}\n.docs-list{display:flex;flex-direction:column;gap:8px}\n.docs-item{display:flex;align-items:center;gap:10px;padding:10px 12px;background:var(--paper-2);border:1px solid var(--ink);font-size:.78rem}\n.docs-item .di-method{font-family:var(--font-mono);font-size:.66rem;font-weight:800;padding:1px 7px;border:1px solid var(--ink);background:var(--paper);flex:none}\n.docs-item .di-path{font-family:var(--font-mono);direction:ltr;font-size:.74rem;color:var(--ink)}\n.docs-item .di-desc{color:var(--text3);font-size:.72rem;margin-inline-start:auto;text-align:end}\n.seg{display:inline-flex;border:1.5px solid var(--ink);background:var(--paper)}\n.seg button{padding:6px 13px;font-size:.76rem;font-weight:700;color:var(--text2);white-space:nowrap;transition:background-color .14s,color .14s;border-inline-start:1px solid var(--ink)}\n.seg button:first-child{border-inline-start:none}\n.seg button:hover{color:var(--ink);background:var(--paper-2)}\n.seg button.on{background:var(--ink);color:var(--paper)}\n.swatches{display:flex;gap:9px;flex-wrap:wrap;align-items:center}\n.swatch{width:28px;height:28px;border:1.5px solid var(--ink);cursor:pointer;transition:transform .12s var(--tr),box-shadow .12s;position:relative;flex:none;box-shadow:2px 2px 0 0 var(--sh-c)}\n.swatch:hover{transform:translateY(-2px);box-shadow:3px 3px 0 0 var(--sh-c)}\n.swatch.on{outline:2px solid var(--ink);outline-offset:2px;box-shadow:2px 2px 0 0 var(--accent)}\n.sw-custom{background:conic-gradient(#7c211a,#8a5a12,#1f4d2b,#6d5cff,#7c211a);display:grid;place-items:center}\n.sw-custom svg{width:12px;height:12px;color:#fff;filter:drop-shadow(0 1px 1px rgba(0,0,0,.5))}\n.color-in{width:44px;height:30px;padding:2px;border:1.5px solid var(--ink);background:var(--paper-2);cursor:pointer}\n\n/* settings */\n.settings-grid{display:flex;flex-direction:column;gap:15px;max-width:860px}\n.set-card{background:var(--paper);border:1.5px solid var(--ink);overflow:hidden;box-shadow:var(--shadow-xs);position:relative}\n.set-card::after{content:\"\";position:absolute;inset:4px;border:1px dotted var(--ink);opacity:.2;pointer-events:none}\n.set-head{display:flex;align-items:center;gap:11px;padding:14px 17px;border-bottom:1.5px solid var(--ink);font-weight:800;font-size:.92rem;position:relative}\n.set-head .sh-ic{display:grid;place-items:center;width:32px;height:32px;border:1.5px solid var(--ink);background:var(--paper-2);color:var(--accent);flex:none}\n.set-head svg{width:16px;height:16px}\n.set-body{padding:16px 18px;display:flex;flex-direction:column;gap:16px;position:relative}\n.set-row{display:flex;align-items:center;gap:14px;flex-wrap:wrap}\n.set-row .sr-info{flex:1;min-width:220px}\n.set-row .sr-title{font-weight:700;font-size:.86rem}\n.set-row .sr-sub{font-size:.73rem;color:var(--text3);margin-top:2px;line-height:1.55}\n.kbd-row{display:flex;align-items:center;justify-content:space-between;padding:8px 0;border-bottom:1px dashed var(--ink);font-size:.79rem;color:var(--text2)}\n.kbd-row:last-child{border-bottom:none}\n.kbd{font-family:var(--font-mono);font-size:.66rem;color:var(--text2);border:1px solid var(--ink);border-bottom-width:2.5px;padding:2px 8px;background:var(--paper-2)}\n\n/* pagination */\n.pager{display:flex;align-items:center;gap:10px;justify-content:center;padding:14px 0 4px;flex-wrap:wrap}\n.pager .pg-info{font-family:var(--font-mono);font-size:.7rem;color:var(--text3)}\n\n/* logs toolbar */\n.keys-toolbar{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:16px}\n.sortbox{display:flex;gap:7px;align-items:center;margin-inline-start:auto;flex-wrap:wrap}\n.sortbox select{width:auto;min-width:112px;height:31px;font-size:.74rem}\n.spacer{flex:1}\n\n/* misc */\n.mono{font-family:var(--font-mono)}\n.ltr{direction:ltr}\n.divider{height:0;border-top:1px dashed var(--ink);margin:16px 0}\n.progress-wrap{display:flex;align-items:center;gap:10px;padding:5px 0;width:100%}\n.progress{flex:1;height:7px;border:1px solid var(--paper);background:transparent;overflow:hidden;padding:1px}\n.progress i{display:block;height:100%;background:var(--accent);width:0;transition:width .3s var(--tr)}\n\n/* scrollbars */\n*{scrollbar-width:thin;scrollbar-color:var(--ink-faint) transparent}\n::-webkit-scrollbar{width:10px;height:10px}\n::-webkit-scrollbar-track{background:transparent}\n::-webkit-scrollbar-thumb{background:var(--ink-faint);border:2px solid var(--paper)}\n::-webkit-scrollbar-thumb:hover{background:var(--ink)}\n\n/* reduced motion */\n@media (prefers-reduced-motion:reduce){\n  *,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important}\n}\nhtml[data-motion=\"off\"] *,html[data-motion=\"off\"] *::before,html[data-motion=\"off\"] *::after{transition:none!important;animation:none!important}\n\n/* ============ sidebar rail (collapsible) ============ */\n.app{transition:grid-template-columns .28s var(--tr)}\n.app.rail{grid-template-columns:66px 1fr}\n.app.rail .sidebar{padding:14px 9px;align-items:center}\n.app.rail .brand{justify-content:center;border-bottom:none;padding:4px 0 8px}\n.app.rail .brand::after{display:none}\n.app.rail .brand-text{display:none}\n.app.rail .nav-item{flex-direction:column;gap:5px;padding:10px 4px;font-size:.6rem}\n.app.rail .nav-item.active::before{inset-inline-start:auto;left:50%;right:auto;top:auto;bottom:3px;transform:translateX(-50%);width:22px;height:3px;outline:none;background:var(--accent)}\n.app.rail .nav-kbd{display:none}\n.app.rail .nav-label{font-size:.58rem}\n.app.rail .side-stats{display:none}\n.app.rail .side-foot{flex-direction:row;justify-content:center;border-top:none;padding-top:4px}\n.app.rail .nav-badge{inset-inline-start:auto;left:38px;right:auto}\n\n.app.rail .side-foot, .app .side-foot{flex-wrap:wrap}\n.app.rail .side-foot .icon-btn{width:24px;height:24px}\n.app.rail .side-foot .icon-btn svg{width:13px;height:13px}\n\n/* ============ responsive ============ */\n@media (max-width:980px){\n  .app .side-foot .icon-btn{width:24px;height:24px}\n  .app .side-foot .icon-btn svg{width:13px;height:13px}\n}\n@media (max-width:1080px){\n  .dash-grid{grid-template-columns:1fr}\n}\n@media (max-width:980px){\n  .main{padding:18px 16px 34px}\n  .topbar{padding:10px 14px;flex-wrap:wrap}\n  .searchbox{max-width:none;flex:1 1 160px}\n  .app{grid-template-columns:66px 1fr}\n  .app .sidebar{padding:14px 9px;align-items:center}\n  .app .brand{justify-content:center;border-bottom:none;padding:4px 0 8px}\n  .app .brand::after{display:none}\n  .app .brand-text{display:none}\n  .app .nav-item{flex-direction:column;gap:5px;padding:10px 4px;font-size:.6rem}\n  .app .nav-label{font-size:.58rem}\n  .app .nav-kbd{display:none}\n  .app .side-stats{display:none}\n  .app .side-foot{flex-direction:row;justify-content:center;border-top:none;padding-top:4px}\n}\n@media (max-width:640px){\n  .top-actions .btn span:last-child{display:none}\n  .btn{padding:0 12px}\n  .form-row,.form-row3{grid-template-columns:1fr}\n  .view-title{font-size:1.15rem}\n  .dash-greet{font-size:1.2rem}\n  .toasts{inset-inline:14px;bottom:14px;max-width:none}\n  .modal-backdrop{padding:12px}\n  .stat-grid{grid-template-columns:repeat(2,1fr)}\n  .quick-grid{grid-template-columns:1fr 1fr}\n  .keys-toolbar{gap:7px}\n  .statusbar{gap:9px;font-size:.58rem;padding:5px 12px}\n  .st-item.hide-sm{display:none}\n  .kr-label{max-width:10ch}\n  .prov-head{padding:8px 10px;gap:8px}\n  .provider-url .pu-txt{max-width:20ch}\n  .modal{box-shadow:5px 5px 0 var(--sh-c)}\n  .usage-row{flex-wrap:wrap}\n  .usage-row .usage-bar{min-width:60%}\n  .dash-range{margin-inline-start:0}\n}\n\n/* ============ v2.1: model intelligence (capability chips/pills + smart badge) ============ */\n.capchips{display:flex;gap:7px;flex-wrap:wrap}\n.capchip{border:1.5px solid var(--ink);background:var(--raise);padding:5px 12px;border-radius:99px;font-size:.72rem;color:var(--text2);cursor:pointer;font-family:inherit;font-weight:700;transition:all .15s;box-shadow:2px 2px 0 var(--sh-c)}\n.capchip:hover{color:var(--text)}\n.capchip .c{font-family:var(--font-mono);color:var(--accent);margin-inline-start:6px;font-size:.64rem}\n.capchip.on{background:var(--accent);color:var(--on-accent)}\n.capchip.on .c{color:var(--on-accent)}\n.capset{display:inline-flex;gap:4px;flex-wrap:wrap}\n.cpill{font-style:normal;font-size:.58rem;border:1px solid var(--border);padding:1px 8px;border-radius:99px;font-weight:700;white-space:nowrap;color:var(--text2)}\n.cpill.cv{color:var(--accent);border-color:var(--accent-border)}\n.cpill.cr{color:#8b5cf6;border-color:rgba(139,92,246,.45)}\n.cpill.cc{color:var(--warn);border-color:var(--warn)}\n.cpill.cw{color:var(--ok);border-color:var(--ok)}\n.cpill.ca{color:#c026d3;border-color:rgba(192,38,211,.45)}\n.cpill.ci{color:#dc2626;border-color:rgba(220,38,38,.4)}\n.cpill.cm{color:var(--bad);border-color:var(--bad)}\n.badge.smart{color:var(--accent);border-color:var(--accent-border);background:var(--accent-softer);cursor:help}\n",
  js: "(function(){\n/* ============ i18n (fa / en) ============ */\nconst I18N = {\n  fa: {\n    'app.name': 'API Router', 'app.tagline': 'دروازه یکپارچه API مدل‌های زبانی',\n    'nav.dashboard': 'داشبورد', 'nav.providers': 'پرووایدرها', 'nav.models': 'مدل‌ها',\n    'nav.keys': 'کلیدهای API', 'nav.logs': 'لاگ‌ها', 'nav.usage': 'مصرف', 'nav.docs': 'راهنمای API', 'nav.workersai': 'Cloudflare AI', 'nav.settings': 'تنظیمات',\n    'search.placeholder': 'جستجوی فرمان، پرووایدر، کلید یا مدل…',\n    'topbar.add': 'افزودن', 'topbar.palette': 'پنل فرمان',\n    'actions.save': 'ذخیره', 'actions.cancel': 'انصراف', 'actions.close': 'بستن', 'actions.confirm': 'تأیید',\n    'actions.copy': 'کپی', 'actions.copied': 'کپی شد', 'actions.edit': 'ویرایش', 'actions.delete': 'حذف',\n    'actions.test': 'تست', 'actions.testAll': 'تست همه', 'actions.refresh': 'بازخوانی',\n    'actions.export': 'خروجی', 'actions.import': 'ورود', 'actions.reset': 'بازنشانی',\n    'actions.enable': 'فعال', 'actions.disable': 'غیرفعال', 'actions.more': 'بیشتر',\n    'status.ready': 'آماده', 'status.connected': 'متصل',\n    'common.none': '—', 'common.loading': 'در حال بارگذاری…', 'common.error': 'خطا',\n    'common.retry': 'تلاش دوباره', 'common.all': 'همه', 'common.search': 'جستجو',\n    'common.of': 'از', 'common.unknown': 'نامشخص', 'common.enabled': 'فعال', 'common.disabled': 'غیرفعال',\n    'common.expired': 'منقضی', 'common.days': 'روز', 'common.requests': 'درخواست', 'common.tokens': 'توکن',\n    'common.cost': 'هزینه', 'common.latency': 'تأخیر', 'common.model': 'مدل', 'common.provider': 'پرووایدر',\n    'common.key': 'کلید', 'common.time': 'زمان', 'common.status': 'وضعیت', 'common.actions': 'عملیات',\n    'common.page': 'صفحه', 'common.next': 'بعدی', 'common.prev': 'قبلی', 'common.today': 'امروز',\n    'st.valid': 'سالم', 'st.invalid': 'نامعتبر', 'st.warn': 'محدودیت', 'st.error': 'خطا', 'st.unknown': 'تست‌نشده',\n    /* login / setup */\n    'login.title': 'ورود به پنل', 'login.sub': 'رمز مدیریت را وارد کنید',\n    'login.btn': 'ورود', 'login.wrong': 'رمز اشتباه است', 'login.locked': 'تلاش زیاد؛ کمی بعد دوباره امتحان کنید',\n    'setup.title': 'خوش آمدید!', 'setup.sub': 'برای شروع، یک رمز مدیریت برای پنل انتخاب کنید (حداقل ۸ کاراکتر)',\n    'setup.btn': 'ساخت رمز و ورود', 'setup.short': 'رمز باید حداقل ۸ کاراکتر باشد',\n    'setup.envNote': 'رمز از طریق متغیر محیطی ADMIN_PASSWORD تنظیم شده است؛ همین رمز را وارد کنید.',\n    'login.err.generic': 'خطا در برقراری ارتباط با سرور',\n    /* dashboard */\n    'dash.hello': 'درود 👋', 'dash.sub': 'خلاصه وضعیت دروازه شما در یک نگاه',\n    'dash.today': 'درخواست امروز', 'dash.todayTokens': 'توکن امروز', 'dash.todayCost': 'هزینه امروز',\n    'dash.avgLatency': 'میانگین تأخیر', 'dash.period': 'دوره', 'dash.requests': 'کل درخواست‌ها',\n    'dash.tokens': 'کل توکن‌ها', 'dash.cost': 'کل هزینه', 'dash.errors': 'خطاها',\n    'dash.byDay': 'روند مصرف روزانه', 'dash.byModel': 'پرکاربردترین مدل‌ها', 'dash.byProvider': 'سهم پرووایدرها',\n    'dash.byKey': 'مصرف کلیدها', 'dash.recent': 'آخرین درخواست‌ها', 'dash.health': 'سلامت کانال‌ها',\n    'dash.quick': 'دسترسی سریع',\n    'dash.q.addProvider': 'افزودن پرووایدر', 'dash.q.addKey': 'ساخت کلید API', 'dash.q.testAll': 'تست همه کانال‌ها', 'dash.q.export': 'پشتیبان‌گیری',\n    'dash.empty.title': 'هنوز پرووایدری ندارید',\n    'dash.empty.sub': 'اولین پرووایدر (مثلاً OpenAI یا Gemini) را اضافه کنید تا دروازه شروع به کار کند.',\n    'dash.empty.start': 'افزودن اولین پرووایدر',\n    'dash.empty.keyNote': 'برای استفاده از API، حداقل یک کلید بسازید.',\n    'dash.days7': '۷ روز', 'dash.days14': '۱۴ روز', 'dash.days30': '۳۰ روز',\n    'dash.channelHealth': '{ok} از {total} کانال سالم',\n    /* providers */\n    'prov.title': 'پرووایدرها', 'prov.sub': 'کانال‌های بالادستی، کلیدها و مدل‌های هر کدام',\n    'prov.new': 'پرووایدر جدید', 'prov.edit': 'ویرایش پرووایدر',\n    'prov.name': 'نام نمایشی', 'prov.namePh': 'مثلاً OpenAI اصلی',\n    'prov.preset': 'سرویس', 'prov.baseUrl': 'Base URL', 'prov.baseUrlPh': 'https://api.example.com/v1',\n    'prov.baseUrlHint': 'مثال: https://api.openai.com — با /v1 در انتها یا بدون آن، هر دو درست کار می‌کند.',\n    'prov.fetchFail': 'واکشی مدل‌ها ناموفق بود',\n    'prov.keys': 'کلیدهای API پرووایدر (هر خط یک کلید)', 'prov.keysPh': 'sk-…\\nsk-…',\n    'prov.keysHint': 'می‌توانید چند کلید بگذارید تا بینشان چرخش (rotation) انجام شود.',\n    'prov.models': 'مدل‌ها (هر خط یک مدل)', 'prov.modelsPh': 'gpt-4o\\ngpt-4o-mini',\n    'prov.modelsHint': 'با دکمه «واکشی مدل‌ها» فهرست را خودکار بگیرید.',\n    'prov.mapping': 'نام‌گذاری مدل‌ها (alias)', 'prov.mappingPh': '{\"gpt4\": \"gpt-4o\"}',\n    'prov.mappingHint': 'JSON: نام دلخواه ← نام واقعی مدل در این پرووایدر',\n    'prov.weight': 'وزن', 'prov.priority': 'اولویت', 'prov.notes': 'یادداشت (اختیاری)',\n    'prov.enabled': 'فعال باشد',\n    'prov.test': 'تست کانال', 'prov.fetch': 'واکشی مدل‌ها',\n    'prov.confirmDel': 'پرووایدر «{name}» با همه کلیدها و تنظیماتش حذف شود؟',\n    'prov.saved': 'پرووایدر ذخیره شد', 'prov.deleted': 'پرووایدر حذف شد',\n    'prov.testOk': 'کانال سالم است ({ms}ms)', 'prov.testBad': 'کانال نامعتبر است',\n    'prov.testErr': 'خطا در برقراری ارتباط', 'prov.testWarn': 'اتصال برقرار است اما مدل‌ها دریافت نشد',\n    'prov.testAllDone': 'تست کامل شد: {ok} سالم، {bad} مشکل‌دار',\n    'prov.testAllRun': 'در حال تست {n} کانال…',\n    'prov.noKeys': 'کلیدی نیست', 'prov.keyCount': '{n} کلید', 'prov.modelCount': '{n} مدل',\n    'prov.untested': 'تست نشده', 'prov.cooling': 'در حالت سرد شدن',\n    'keys.collapseAll': 'جمع کردن همه', 'act.logout': 'خروج از پنل',\n    'common.hours': 'ساعت',\n    'prov.err.baseUrl': 'Base URL نامعتبر است (باید با http یا https شروع شود)',\n    'prov.err.keys': 'حداقل یک کلید API وارد کنید',\n    'prov.keysOnPage': 'کلیدهای این کانال', 'prov.keyStatus': 'وضعیت', 'prov.keyLastLatency': 'آخرین تأخیر',\n    /* models */\n    'models.title': 'مدل‌ها', 'models.sub': 'کاتالوگ یکپارچه مدل‌های همه پرووایدرها + قیمت‌گذاری',\n    'models.search': 'فیلتر مدل…', 'models.name': 'مدل', 'models.channels': 'کانال‌ها',\n    'models.pricingIn': 'ورودی ($/1M)', 'models.pricingOut': 'خروجی ($/1M)',\n    'models.custom': 'قیمت سفارشی', 'models.setDefault': 'ثبت قیمت',\n    'models.reset': 'حذف سفارشی', 'models.none': 'مدلی نیست — ابتدا پرووایدر و مدل اضافه کنید',\n    'models.saved': 'قیمت ذخیره شد', 'models.resetOk': 'قیمت سفارشی حذف شد',\n    'models.total': '{n} مدل فعال',\n    /* api keys */\n    'keys.title': 'کلیدهای API', 'keys.sub': 'کلیدهای مجازی که به دیگران می‌دهید (sk-gp-…)',\n    'keys.new': 'کلید جدید', 'keys.edit': 'ویرایش کلید', 'keys.name': 'نام', 'keys.namePh': 'مثلاً اپ موبایل، تیم فروش…',\n    'keys.key': 'کلید', 'keys.allowed': 'مدل‌های مجاز', 'keys.allowedPh': 'خالی = همه (هر خط یک مدل، * مجاز است)',\n    'keys.rpm': 'سقف درخواست در دقیقه (RPM)', 'keys.quotaUsd': 'سقف هزینه (دلار)',\n    'keys.quotaTokens': 'سقف توکن', 'keys.quotaRequests': 'سقف تعداد درخواست',\n    'keys.expires': 'تاریخ انقضا (اختیاری)', 'keys.note': 'یادداشت (اختیاری)',\n    'keys.enabled': 'فعال باشد',\n    'keys.usage': 'مصرف', 'keys.usageCost': '{used} از {limit} دلار',\n    'keys.usageTokens': '{used} از {limit} توکن',\n    'keys.usageReqs': '{used} از {limit} درخواست',\n    'keys.unlimited': 'نامحدود', 'keys.requestsUsed': '{n} درخواست',\n    'keys.lastUsed': 'آخرین استفاده', 'keys.never': 'هرگز',\n    'keys.created': 'ساخته‌شده', 'keys.regenerate': 'بازسازی کلید',\n    'keys.resetUsage': 'صفر کردن مصرف', 'keys.reveal': 'نمایش', 'keys.hide': 'مخفی',\n    'keys.copyEnv': 'کپی ENV', 'keys.copyCurl': 'کپی CURL',\n    'keys.confirmDel': 'کلید «{name}» حذف شود؟', 'keys.confirmRegen': 'کلید فعلی باطل و کلید جدید ساخته شود؟',\n    'keys.saved': 'کلید ذخیره شد', 'keys.deleted': 'کلید حذف شد', 'keys.copied': 'کلید کپی شد',\n    'keys.created_title': 'کلید ساخته شد', 'keys.created_sub': 'این کلید را همین‌جا کپی کنید — دوباره نمایش داده نمی‌شود (مگر با «نمایش»).',\n    'keys.empty.title': 'هنوز کلیدی ندارید', 'keys.empty.sub': 'یک کلید بسازید تا از API استفاده کنید.',\n    'keys.err.name': 'نام کلید الزامی است',\n    /* logs */\n    'logs.title': 'لاگ درخواست‌ها', 'logs.sub': 'تمام درخواست‌های عبوری از دروازه',\n    'logs.filters': 'فیلترها', 'logs.allKeys': 'همه کلیدها', 'logs.allModels': 'همه مدل‌ها',\n    'logs.allProviders': 'همه پرووایدرها', 'logs.status': 'نتیجه', 'logs.okOnly': 'موفق', 'logs.errOnly': 'ناموفق',\n    'logs.from': 'از تاریخ', 'logs.to': 'تا تاریخ', 'logs.clear': 'پاک‌کردن فیلترها',\n    'logs.cleanup': 'حذف لاگ‌های قدیمی', 'logs.clearAll': 'پاک‌کردن همه لاگ‌ها',\n    'logs.confirmClear': 'همه لاگ‌ها پاک شوند؟ این عمل بازگشت‌پذیر نیست!',\n    'logs.exportCsv': 'خروجی CSV', 'logs.empty': 'لاگی مطابق فیلترها نیست',\n    'logs.in': 'ورودی', 'logs.out': 'خروجی', 'logs.stream': 'استریم',\n    'logs.latency': 'تأخیر', 'logs.ip': 'IP', 'logs.error': 'خطا', 'logs.detail': 'جزئیات',\n    'logs.totalFound': '{n} رکورد',\n    /* usage */\n    'usage.title': 'گزارش مصرف', 'usage.sub': 'تحلیل تجمیعی بر اساس کلید، مدل و پرووایدر',\n    'usage.byKey': 'بر اساس کلید', 'usage.byModel': 'بر اساس مدل', 'usage.byProvider': 'بر اساس پرووایدر',\n    'usage.requestCount': 'درخواست', 'usage.tokenCount': 'توکن', 'usage.costCount': 'هزینه ($)',\n    'usage.noData': 'برای این دوره داده‌ای نیست',\n    /* docs */\n    'docs.title': 'راهنمای API', 'docs.sub': 'این دروازه با هر اپلیکیشن سازگار با OpenAI / Anthropic / Gemini کار می‌کند',\n    'docs.baseUrl': 'Base URL شما', 'docs.endpoints': 'مسیرهای دسترسی', 'docs.examples': 'نمونه‌ها',\n    'docs.quickstart': 'شروع سریع', 'docs.curl': 'cURL', 'docs.js': 'JavaScript', 'docs.py': 'Python',\n    'docs.copyKey': 'کلید تست', 'docs.selectKey': 'کلید API خود را انتخاب کنید:',\n    'docs.noKeys': 'برای نمونه‌سازی ابتدا یک کلید بسازید.',\n    'docs.clients': 'نکته: در اپ‌هایی مثل ChatBox یا LibreChat فقط Base URL و کلید sk-gp را وارد کنید.',\n    /* leaderboard */\n    /* Cloudflare Workers AI */\n    'wa.sub': 'مدل‌های اختصاصی Cloudflare از طریق بایندینگ AI — بدون کلید، داخل همان Worker',\n    'wa.status': 'وضعیت اتصال', 'wa.binding': 'بایندینگ AI', 'wa.bound': 'متصل', 'wa.notBound': 'وجود ندارد',\n    'wa.bindingOn': 'بایندینگ AI به این Worker متصل است — مدل‌های Cloudflare قابل استفاده‌اند.',\n    'wa.bindingOff': 'بایندینگ AI متصل نیست. در داشبورد Cloudflare: Worker → Settings → Bindings → Add → Workers AI Bindings (نام AI).',\n    'wa.channel': 'کانال سرویس', 'wa.noChannel': 'کانالی ساخته نشده است', 'wa.enable': 'افزودن کانال',\n    'wa.enabled': 'کانال Cloudflare AI اضافه شد و مدل‌ها خودکار اضافه می‌شوند',\n    'wa.disabled': 'کانال Cloudflare AI غیرفعال شد',\n    'wa.refreshModels': 'بازخوانی فهرست مدل‌ها', 'wa.modelsRefreshed': 'فهرست مدل‌ها بازخوانی شد',\n    'wa.howTo': 'برای فعال‌سازی: در داشبورد Cloudflare وارد Worker شوید → Settings → Bindings → Add binding → Workers AI Bindings و نام متغیر را AI بگذارید. سپس این صفحه را دوباره باز کنید و «افزودن کانال» را بزنید. همه مدل‌های @cf/… خودکار اضافه می‌شوند و در چت رایگان عمومی هم استفاده می‌شوند.',\n    'wa.models': 'مدل‌های Cloudflare AI', 'wa.kind': 'نوع', 'wa.kindChat': 'گفتگو', 'wa.kindEmbed': 'جاسازی', 'wa.kindSTT': 'گفتار به متن', 'wa.kindImage': 'تصویر',\n    /* per-key testing */\n    'prov.testKeys': 'تست همه کلیدها', 'prov.testKeysOk': 'همه {ok} کلید سالم است',\n    'prov.testKeysDone': 'تست کلیدها: {ok} سالم، {bad} مشکل‌دار',\n    'prov.testAllKeys': '{ok} کلید سالم / {bad} مشکل‌دار',\n    'prov.typeWorkers': 'Cloudflare Workers AI (بایندینگ — بدون کلید)',\n    /* settings */\n    'set.title': 'تنظیمات', 'set.sub': 'شخصی‌سازی ظاهر، امنیت و داده‌ها',\n    'set.appearance': 'ظاهر', 'set.language': 'زبان', 'set.security': 'امنیت', 'set.data': 'داده‌ها',\n    'set.about': 'درباره', 'set.gateway': 'دروازه',\n    'set.theme': 'حالت نمایش', 'set.theme.d': 'تاریک', 'set.theme.l': 'روشن', 'set.theme.a': 'سیستم',\n    'set.accent': 'رنگ کاربری', 'set.accent.custom': 'رنگ دلخواه',\n    'set.zoom': 'اندازه رابط', 'set.motion': 'انیمیشن‌ها', 'set.motion.on': 'فعال', 'set.motion.off': 'غیرفعال',\n    'set.lang.fa': 'فارسی', 'set.lang.en': 'English',\n    'set.siteName': 'نام سایت', 'set.tagline': 'شعار (زیر نام)', 'set.retention': 'نگهداری لاگ‌ها (روز)',\n    'set.maxAttempts': 'حداکثر تلاش روی کانال‌ها', 'set.timeout': 'تایم‌اوت بالادست (میلی‌ثانیه)',\n    'set.session': 'مدت اعتبار نشست (ساعت)',\n    'set.changePass': 'تغییر رمز مدیریت', 'set.passCurrent': 'رمز فعلی', 'set.passNew': 'رمز جدید (حداقل ۸)',\n    'set.passSaved': 'رمز تغییر کرد', 'set.passWrong': 'رمز فعلی اشتباه است', 'set.passShort': 'رمز جدید خیلی کوتاه است',\n    'set.envPass': 'رمز از طریق متغیر ADMIN_PASSWORD کار می‌کند؛ برای تغییر آن را در Cloudflare ویرایش کنید.',\n    'set.backup': 'پشتیبان‌گیری و بازگردانی', 'set.backup.sub': 'خروجی کامل JSON شامل پرووایدرها، کلیدها و تنظیمات',\n    'set.export': 'خروجی JSON', 'set.import': 'بازگردانی از فایل', 'set.imported': 'داده‌ها بازگردانی شد',\n    'set.importBad': 'فایل نامعتبر است', 'set.confirmImport': 'داده‌های فعلی با فایل جدید ادغام شوند؟',\n    'set.resetLogs': 'پاک‌کردن لاگ‌ها و آمار', 'set.resetUsage': 'صفر کردن شمارنده مصرف کلیدها',\n    'set.resetAll': 'بازنشانی کامل (خطر!)', 'set.resetAll.confirm': 'همه داده‌ها برای همیشه حذف شوند؟ این عمل بازگشت‌پذیر نیست!',\n    'set.reset.done': 'انجام شد',\n    /* v2 — routing / resilience / public site */\n    'set.routing': 'مسیریابی و پایداری', 'set.routing.sub': 'سوییچ خودکار به بهترین کانال و کلید',\n    'set.routingMode': 'حالت مسیریابی', 'set.routingMode.sub': 'هوشمند: انتخاب خودکار بهترین کانال بر اساس تأخیر و خطا',\n    'set.routing.smart': 'هوشمند', 'set.routing.weighted': 'توازن بار (وزنی)',\n    'set.cooldown': 'زمان خنک‌شدن کلید خطادار (دقیقه)', 'set.cooldown.sub': 'بعد از خطا، کلید موقتاً کنار گذاشته می‌شود',\n    'set.failThreshold': 'آستانه شکست تا باطل‌شدن کلید', 'set.failThreshold.sub': 'بعد از این تعداد خطای متوالی، کلید «نامعتبر» می‌شود',\n    'set.autoTest': 'تست سلامت خودکار (ساعت)', 'set.autoTest.sub': '۰ = خاموش؛ هر چند ساعت یک‌بار همه کانال‌ها و کلیدها تست می‌شوند',\n    /* v2.1 — model intelligence */\n    'set.smartRouting': 'تشخیص هوشمند درخواست', 'set.smartRouting.sub': 'تحلیل هر درخواست و تعویض خودکار مدل وقتی مدل فعلی قابلیت لازم (بینایی، جستجوی وب، صدا، برداری) را ندارد',\n    'set.smartStrict': 'حالت سخت‌گیرانه تعویض مدل', 'set.smartStrict.sub': 'وقتی هیچ مدل مناسبی پیدا نشود: تلاش = ارسال به همان مدل، خطا = رد درخواست با ۴۰۰',\n    'set.strict.on': 'خطا بده', 'set.strict.off': 'تلاش کن',\n    'cap.chat': 'گفتگو', 'cap.vision': 'بینایی', 'cap.reasoning': 'استدلال', 'cap.code': 'کدنویسی',\n    'cap.websearch': 'جستجوی وب', 'cap.stt': 'گفتار به متن', 'cap.tts': 'متن به گفتار', 'cap.audiochat': 'گفتگوی صوتی',\n    'cap.embed': 'برداری', 'cap.rerank': 'رتبه‌بندی', 'cap.imagegen': 'تولید تصویر', 'cap.video': 'ویدئو', 'cap.moderation': 'ایمنی',\n    'models.caps': 'قابلیت‌ها',\n    'logs.smart': 'مسیر هوشمند',\n    'set.healthCheckNow': 'تست همه کانال‌ها همین حالا', 'set.healthCheckNow.sub': 'اجرای دستی همان تست خودکار',\n    'set.healthCheck.done': 'تست سلامت کامل شد',\n    'set.publicSite': 'سایت عمومی و چت رایگان',\n    'set.playground': 'چت رایگان عمومی (API، بدون کلید)', 'set.playground.sub': 'مسیر /api/playground با مدل‌های رایگان — از صفحه اصلی حذف شد و فقط به‌صورت API در دسترس است',\n    'set.playgroundRpm': 'سقف پیام چت رایگان در دقیقه', 'set.playgroundRpm.sub': 'محدودیت هر IP برای اینکه سرویس رایگان بماند',\n    'set.publicStatus': 'تابلوی وضعیت عمومی', 'set.publicStatus.sub': 'نمایش سلامت زنده کانال‌ها روی صفحه اصلی',\n    'set.importApipad': 'ورود از ApiPad', 'set.importApipad.paste': 'چسباندن خروجی ApiPad',\n    'set.apipad.sub': 'خروجی JSON برنامه ApiPad (نسخه ۲ و ۱) یا فایل .env آن را وارد کنید؛ کلیدها به کانال‌های هم‌آدرس اضافه یا کانال جدید ساخته می‌شود.',\n    'set.apipad.pasteHint': 'محتوای فایل خروجی ApiPad را اینجا بچسبانید (JSON یا .env)',\n    'set.apipad.confirm': 'کلیدهای این خروجی به دروازه اضافه شوند؟',\n    'set.apipad.done': 'از ApiPad وارد شد: {p} کانال جدید، {k} کلید',\n    'set.apipad.err.empty': 'ورودی خالی است', 'set.apipad.err.format': 'قالب ورودی شناخته نشد',\n    'set.apipad.err.noKeys': 'هیچ کلیدی در این ورودی پیدا نشد',\n    'set.about.body': 'API Router — دروازه LLM روی Cloudflare Workers یا سرور خودتان. تمام پردازش و داده‌ها در دیتابیس D1 اکانت خودتان نگهداری می‌شود.',\n    'set.shortcuts': 'میان‌برها',\n    'set.sc.palette': 'پنل فرمان', 'set.sc.views': 'جابجایی نماها', 'set.sc.sidebar': 'جمع/باز نوار کناری', 'set.sc.close': 'بستن پنجره‌ها',\n    /* palette */\n    'palette.placeholder': 'فرمان یا عبارت را جستجو کنید…', 'palette.empty': 'چیزی یافت نشد',\n    /* notifications */\n    'notif.empty': 'هیچ هشداری نیست — همه‌چیز روبراه است',\n    'notif.quotaWarn': 'مصرف «{label}» به {p}٪ رسیده',\n    'notif.quotaCritical': 'مصرف «{label}» به {p}٪ رسیده — تقریباً تمام',\n    'notif.quotaDone': 'اعتبار «{label}» تمام شده',\n    'notif.expired': 'کلید «{label}» منقضی شده',\n    'notif.expiryWarn': '«{label}» تا {d} روز آینده منقضی می‌شود',\n    'notif.invalidChannel': 'کانال «{name}» در تست نامعتبر شناخته شد',\n    'notif.manage': 'مدیریت',\n    /* toasts / misc */\n    'toast.saved': 'ذخیره شد', 'toast.deleted': 'حذف شد', 'toast.error': 'خطا',\n    'toast.netError': 'خطای ارتباط با سرور',\n    'copy.curl': 'دستور curl کپی شد', 'copy.env': 'متغیر محیطی کپی شد',\n    'date.now': 'همین حالا', 'date.min': '{n} دقیقه پیش', 'date.hour': '{n} ساعت پیش', 'date.day': '{n} روز پیش',\n    'err.required': 'فیلدهای الزامی را پر کنید',\n    'confirm.title': 'تأیید عمل', 'confirm.del': 'حذف',\n    'unit.req': 'درخواست', 'unit.tok': 'توکن', 'unit.usd': '$',\n  },\n  en: {\n    'app.name': 'API Router', 'app.tagline': 'Unified LLM API gateway',\n    'nav.dashboard': 'Dashboard', 'nav.providers': 'Providers', 'nav.models': 'Models',\n    'nav.keys': 'API Keys', 'nav.logs': 'Logs', 'nav.usage': 'Usage', 'nav.docs': 'API Docs', 'nav.workersai': 'Cloudflare AI', 'nav.settings': 'Settings',\n    'search.placeholder': 'Search commands, providers, keys or models…',\n    'topbar.add': 'Add', 'topbar.palette': 'Command palette',\n    'actions.save': 'Save', 'actions.cancel': 'Cancel', 'actions.close': 'Close', 'actions.confirm': 'Confirm',\n    'actions.copy': 'Copy', 'actions.copied': 'Copied', 'actions.edit': 'Edit', 'actions.delete': 'Delete',\n    'actions.test': 'Test', 'actions.testAll': 'Test all', 'actions.refresh': 'Refresh',\n    'actions.export': 'Export', 'actions.import': 'Import', 'actions.reset': 'Reset',\n    'actions.enable': 'Enable', 'actions.disable': 'Disable', 'actions.more': 'More',\n    'status.ready': 'Ready', 'status.connected': 'Connected',\n    'common.none': '—', 'common.loading': 'Loading…', 'common.error': 'Error',\n    'common.retry': 'Retry', 'common.all': 'All', 'common.search': 'Search',\n    'common.of': 'of', 'common.unknown': 'Unknown', 'common.enabled': 'Enabled', 'common.disabled': 'Disabled',\n    'common.expired': 'Expired', 'common.days': 'days', 'common.requests': 'requests', 'common.tokens': 'tokens',\n    'common.cost': 'Cost', 'common.latency': 'Latency', 'common.model': 'Model', 'common.provider': 'Provider',\n    'common.key': 'Key', 'common.time': 'Time', 'common.status': 'Status', 'common.actions': 'Actions',\n    'common.page': 'Page', 'common.next': 'Next', 'common.prev': 'Prev', 'common.today': 'Today',\n    'st.valid': 'Valid', 'st.invalid': 'Invalid', 'st.warn': 'Rate limited', 'st.error': 'Error', 'st.unknown': 'Untested',\n    'login.title': 'Sign in', 'login.sub': 'Enter the admin password',\n    'login.btn': 'Sign in', 'login.wrong': 'Wrong password', 'login.locked': 'Too many attempts; try again shortly',\n    'setup.title': 'Welcome!', 'setup.sub': 'Choose an admin password to get started (min 8 characters)',\n    'setup.btn': 'Create password & sign in', 'setup.short': 'Password must be at least 8 characters',\n    'setup.envNote': 'A password is set via the ADMIN_PASSWORD environment variable; enter that password.',\n    'login.err.generic': 'Server communication error',\n    'dash.hello': 'Hello 👋', 'dash.sub': 'A quick overview of your gateway',\n    'dash.today': 'Requests today', 'dash.todayTokens': 'Tokens today', 'dash.todayCost': 'Cost today',\n    'dash.avgLatency': 'Avg latency', 'dash.period': 'Period', 'dash.requests': 'Total requests',\n    'dash.tokens': 'Total tokens', 'dash.cost': 'Total cost', 'dash.errors': 'Errors',\n    'dash.byDay': 'Daily usage trend', 'dash.byModel': 'Top models', 'dash.byProvider': 'Requests by provider',\n    'dash.byKey': 'Usage by key', 'dash.recent': 'Recent requests', 'dash.health': 'Channel health',\n    'dash.quick': 'Quick actions',\n    'dash.q.addProvider': 'Add provider', 'dash.q.addKey': 'Create API key', 'dash.q.testAll': 'Test all channels', 'dash.q.export': 'Backup',\n    'dash.empty.title': 'No providers yet',\n    'dash.empty.sub': 'Add your first provider (e.g. OpenAI or Gemini) to start routing.',\n    'dash.empty.start': 'Add first provider',\n    'dash.empty.keyNote': 'Create at least one API key to use the gateway.',\n    'dash.days7': '7 days', 'dash.days14': '14 days', 'dash.days30': '30 days',\n    'dash.channelHealth': '{ok} of {total} channels healthy',\n    'prov.title': 'Providers', 'prov.sub': 'Upstream channels, their keys and models',\n    'prov.new': 'New provider', 'prov.edit': 'Edit provider',\n    'prov.name': 'Display name', 'prov.namePh': 'e.g. My OpenAI',\n    'prov.preset': 'Service', 'prov.baseUrl': 'Base URL', 'prov.baseUrlPh': 'https://api.example.com/v1',\n    'prov.baseUrlHint': 'e.g. https://api.openai.com — with or without /v1 at the end, both work.',\n    'prov.fetchFail': 'Fetching models failed',\n    'prov.keys': 'Provider API keys (one per line)', 'prov.keysPh': 'sk-…\\nsk-…',\n    'prov.keysHint': 'Add multiple keys and they will rotate automatically.',\n    'prov.models': 'Models (one per line)', 'prov.modelsPh': 'gpt-4o\\ngpt-4o-mini',\n    'prov.modelsHint': 'Use “Fetch models” to load the list automatically.',\n    'prov.mapping': 'Model aliases', 'prov.mappingPh': '{\"gpt4\": \"gpt-4o\"}',\n    'prov.mappingHint': 'JSON: friendly name → real upstream model name',\n    'prov.weight': 'Weight', 'prov.priority': 'Priority', 'prov.notes': 'Notes (optional)',\n    'prov.enabled': 'Enabled',\n    'prov.test': 'Test channel', 'prov.fetch': 'Fetch models',\n    'prov.confirmDel': 'Delete provider “{name}” with all its keys and settings?',\n    'prov.saved': 'Provider saved', 'prov.deleted': 'Provider deleted',\n    'prov.testOk': 'Channel is valid ({ms}ms)', 'prov.testBad': 'Channel is invalid',\n    'prov.testErr': 'Connection error', 'prov.testWarn': 'Connection works but models were not listed',\n    'prov.testAllDone': 'Testing done: {ok} ok, {bad} failed',\n    'prov.testAllRun': 'Testing {n} channels…',\n    'prov.noKeys': 'No keys', 'prov.keyCount': '{n} keys', 'prov.modelCount': '{n} models',\n    'prov.untested': 'Untested', 'prov.cooling': 'Cooling down',\n    'keys.collapseAll': 'Collapse all', 'act.logout': 'Sign out',\n    'common.hours': 'hours',\n    'prov.err.baseUrl': 'Invalid Base URL (must start with http/https)',\n    'prov.err.keys': 'Enter at least one API key',\n    'prov.keysOnPage': 'Keys of this channel', 'prov.keyStatus': 'Status', 'prov.keyLastLatency': 'Last latency',\n    'models.title': 'Models', 'models.sub': 'Unified catalog across providers + pricing',\n    'models.search': 'Filter models…', 'models.name': 'Model', 'models.channels': 'Channels',\n    'models.pricingIn': 'Input ($/1M)', 'models.pricingOut': 'Output ($/1M)',\n    'models.custom': 'custom', 'models.setDefault': 'Set price',\n    'models.reset': 'Remove custom', 'models.none': 'No models — add a provider first',\n    'models.saved': 'Price saved', 'models.resetOk': 'Custom price removed',\n    'models.total': '{n} active models',\n    'keys.title': 'API Keys', 'keys.sub': 'Virtual keys you hand out (sk-gp-…)',\n    'keys.new': 'New key', 'keys.edit': 'Edit key', 'keys.name': 'Name', 'keys.namePh': 'e.g. mobile app, sales team…',\n    'keys.key': 'Key', 'keys.allowed': 'Allowed models', 'keys.allowedPh': 'empty = all (one per line, * wildcard)',\n    'keys.rpm': 'Requests per minute limit (RPM)', 'keys.quotaUsd': 'Cost quota (USD)',\n    'keys.quotaTokens': 'Token quota', 'keys.quotaRequests': 'Request quota',\n    'keys.expires': 'Expiry date (optional)', 'keys.note': 'Note (optional)',\n    'keys.enabled': 'Enabled',\n    'keys.usage': 'Usage', 'keys.usageCost': '{used} of {limit} USD',\n    'keys.usageTokens': '{used} of {limit} tokens',\n    'keys.usageReqs': '{used} of {limit} requests',\n    'keys.unlimited': 'unlimited', 'keys.requestsUsed': '{n} requests',\n    'keys.lastUsed': 'Last used', 'keys.never': 'Never',\n    'keys.created': 'Created', 'keys.regenerate': 'Regenerate key',\n    'keys.resetUsage': 'Reset usage', 'keys.reveal': 'Reveal', 'keys.hide': 'Hide',\n    'keys.copyEnv': 'Copy ENV', 'keys.copyCurl': 'Copy CURL',\n    'keys.confirmDel': 'Delete key “{name}”?', 'keys.confirmRegen': 'Invalidate the current key and generate a new one?',\n    'keys.saved': 'Key saved', 'keys.deleted': 'Key deleted', 'keys.copied': 'Key copied',\n    'keys.created_title': 'Key created', 'keys.created_sub': 'Copy it now — it will not be shown again (except via “Reveal”).',\n    'keys.empty.title': 'No keys yet', 'keys.empty.sub': 'Create a key to start using the API.',\n    'keys.err.name': 'Key name is required',\n    'logs.title': 'Request Logs', 'logs.sub': 'Everything that passed through the gateway',\n    'logs.filters': 'Filters', 'logs.allKeys': 'All keys', 'logs.allModels': 'All models',\n    'logs.allProviders': 'All providers', 'logs.status': 'Result', 'logs.okOnly': 'Success', 'logs.errOnly': 'Failed',\n    'logs.from': 'From', 'logs.to': 'To', 'logs.clear': 'Clear filters',\n    'logs.cleanup': 'Purge old logs', 'logs.clearAll': 'Clear all logs',\n    'logs.confirmClear': 'Delete all logs? This cannot be undone!',\n    'logs.exportCsv': 'Export CSV', 'logs.empty': 'No logs match the filters',\n    'logs.in': 'In', 'logs.out': 'Out', 'logs.stream': 'Stream',\n    'logs.latency': 'Latency', 'logs.ip': 'IP', 'logs.error': 'Error', 'logs.detail': 'Details',\n    'logs.totalFound': '{n} records',\n    'usage.title': 'Usage Reports', 'usage.sub': 'Aggregated by key, model and provider',\n    'usage.byKey': 'By key', 'usage.byModel': 'By model', 'usage.byProvider': 'By provider',\n    'usage.requestCount': 'Requests', 'usage.tokenCount': 'Tokens', 'usage.costCount': 'Cost ($)',\n    'usage.noData': 'No data for this period',\n    'docs.title': 'API Docs', 'docs.sub': 'Works with any OpenAI / Anthropic / Gemini compatible app',\n    'docs.baseUrl': 'Your Base URL', 'docs.endpoints': 'Endpoints', 'docs.examples': 'Examples',\n    'docs.quickstart': 'Quick start', 'docs.curl': 'cURL', 'docs.js': 'JavaScript', 'docs.py': 'Python',\n    'docs.copyKey': 'Test key', 'docs.selectKey': 'Pick one of your API keys:',\n    'docs.noKeys': 'Create an API key first to see live examples.',\n    'docs.clients': 'Tip: in apps like ChatBox or LibreChat, just set the Base URL and your sk-gp key.',\n    /* leaderboard */\n    /* Cloudflare Workers AI */\n    'wa.sub': 'Cloudflare models through the AI binding — no key needed',\n    'wa.status': 'Connection', 'wa.binding': 'AI binding', 'wa.bound': 'Connected', 'wa.notBound': 'Missing',\n    'wa.bindingOn': 'The AI binding is attached — Cloudflare models are usable.',\n    'wa.bindingOff': 'No AI binding. Cloudflare dashboard: Worker → Settings → Bindings → Add → Workers AI Bindings (name: AI).',\n    'wa.channel': 'Channel', 'wa.noChannel': 'No channel yet', 'wa.enable': 'Add channel',\n    'wa.enabled': 'Cloudflare AI channel added — models are auto-listed',\n    'wa.disabled': 'Cloudflare AI channel disabled',\n    'wa.refreshModels': 'Refresh model list', 'wa.modelsRefreshed': 'Model list refreshed',\n    'wa.howTo': 'To enable: open the Worker in the Cloudflare dashboard → Settings → Bindings → Add binding → Workers AI Bindings, variable name AI. Reload this page, then click \"Add channel\". All @cf/… models are auto-listed and also power the public playground.',\n    'wa.models': 'Cloudflare AI models', 'wa.kind': 'Kind', 'wa.kindChat': 'Chat', 'wa.kindEmbed': 'Embedding', 'wa.kindSTT': 'Speech-to-text', 'wa.kindImage': 'Image',\n    /* per-key testing */\n    'prov.testKeys': 'Test all keys', 'prov.testKeysOk': 'All {ok} keys are healthy',\n    'prov.testKeysDone': 'Key test: {ok} healthy, {bad} failing',\n    'prov.testAllKeys': '{ok} healthy / {bad} failing keys',\n    'prov.typeWorkers': 'Cloudflare Workers AI (binding — keyless)',\n    'set.title': 'Settings', 'set.sub': 'Appearance, security and data',\n    'set.appearance': 'Appearance', 'set.language': 'Language', 'set.security': 'Security', 'set.data': 'Data',\n    'set.about': 'About', 'set.gateway': 'Gateway',\n    'set.theme': 'Theme', 'set.theme.d': 'Dark', 'set.theme.l': 'Light', 'set.theme.a': 'System',\n    'set.accent': 'Accent color', 'set.accent.custom': 'Custom',\n    'set.zoom': 'UI scale', 'set.motion': 'Animations', 'set.motion.on': 'On', 'set.motion.off': 'Off',\n    'set.lang.fa': 'فارسی', 'set.lang.en': 'English',\n    'set.siteName': 'Site name', 'set.tagline': 'Tagline', 'set.retention': 'Log retention (days)',\n    'set.maxAttempts': 'Max channel attempts', 'set.timeout': 'Upstream timeout (ms)',\n    'set.session': 'Session lifetime (hours)',\n    'set.changePass': 'Change admin password', 'set.passCurrent': 'Current password', 'set.passNew': 'New password (min 8)',\n    'set.passSaved': 'Password changed', 'set.passWrong': 'Current password is wrong', 'set.passShort': 'New password too short',\n    'set.envPass': 'Login is handled by the ADMIN_PASSWORD env var; edit it in Cloudflare.',\n    'set.backup': 'Backup & restore', 'set.backup.sub': 'Full JSON export incl. providers, keys and settings',\n    'set.export': 'Export JSON', 'set.import': 'Restore from file', 'set.imported': 'Data restored',\n    'set.importBad': 'Invalid file', 'set.confirmImport': 'Merge current data with the imported file?',\n    'set.resetLogs': 'Clear logs & stats', 'set.resetUsage': 'Reset key usage counters',\n    'set.resetAll': 'Factory reset (danger!)', 'set.resetAll.confirm': 'Permanently delete ALL data? This cannot be undone!',\n    'set.reset.done': 'Done',\n    /* v2 — routing / resilience / public site */\n    'set.routing': 'Routing & resilience', 'set.routing.sub': 'Automatic switching to the best channel & key',\n    'set.routingMode': 'Routing mode', 'set.routingMode.sub': 'Smart: auto-pick the best channel by latency and failures',\n    'set.routing.smart': 'Smart', 'set.routing.weighted': 'Weighted LB',\n    'set.cooldown': 'Failing-key cooldown (minutes)', 'set.cooldown.sub': 'A failed key is temporarily skipped',\n    'set.failThreshold': 'Failures before a key is invalid', 'set.failThreshold.sub': 'After this many consecutive errors the key is marked invalid',\n    'set.autoTest': 'Auto health-check (hours)', 'set.autoTest.sub': '0 = off; re-tests every channel & key every N hours',\n    /* v2.1 — model intelligence */\n    'set.smartRouting': 'Smart request detection', 'set.smartRouting.sub': 'Analyze every request and auto-switch the model when the current one lacks a needed capability (vision, web search, audio, embeddings)',\n    'set.smartStrict': 'Strict model swapping', 'set.smartStrict.sub': 'When no capable model exists: try = forward to the original model, error = reject with 400',\n    'set.strict.on': 'Reject', 'set.strict.off': 'Try anyway',\n    'cap.chat': 'Chat', 'cap.vision': 'Vision', 'cap.reasoning': 'Reasoning', 'cap.code': 'Coding',\n    'cap.websearch': 'Web search', 'cap.stt': 'Speech→text', 'cap.tts': 'Text→speech', 'cap.audiochat': 'Voice chat',\n    'cap.embed': 'Embeddings', 'cap.rerank': 'Rerank', 'cap.imagegen': 'Image gen', 'cap.video': 'Video', 'cap.moderation': 'Moderation',\n    'models.caps': 'Capabilities',\n    'logs.smart': 'Smart route',\n    'set.healthCheckNow': 'Run full health check now', 'set.healthCheckNow.sub': 'Manual run of the automatic sweep',\n    'set.healthCheck.done': 'Health check finished',\n    'set.publicSite': 'Public site & free chat',\n    'set.playground': 'Free public chat (API, no key)', 'set.playground.sub': 'The /api/playground route with the free models — removed from the homepage, API only',\n    'set.playgroundRpm': 'Free-chat messages/minute', 'set.playgroundRpm.sub': 'Per-IP limit that keeps the free tier alive',\n    'set.publicStatus': 'Public status board', 'set.publicStatus.sub': 'Show live channel health on the homepage',\n    'set.importApipad': 'Import from ApiPad', 'set.importApipad.paste': 'Paste ApiPad export',\n    'set.apipad.sub': 'Import the ApiPad app export (JSON v2/v1) or its .env file; keys merge into channels with the same Base URL or create new ones.',\n    'set.apipad.pasteHint': 'Paste the ApiPad export content here (JSON or .env)',\n    'set.apipad.confirm': 'Import the keys from this export into the gateway?',\n    'set.apipad.done': 'Imported from ApiPad: {p} new channels, {k} keys',\n    'set.apipad.err.empty': 'Input is empty', 'set.apipad.err.format': 'Unrecognized format',\n    'set.apipad.err.noKeys': 'No keys found in the input',\n    'set.about.body': 'API Router — an LLM gateway on Cloudflare Workers or your own server. All data lives in your own database.',\n    'set.shortcuts': 'Shortcuts',\n    'set.sc.palette': 'Command palette', 'set.sc.views': 'Switch views', 'set.sc.sidebar': 'Toggle sidebar', 'set.sc.close': 'Close dialogs',\n    'palette.placeholder': 'Search commands or text…', 'palette.empty': 'Nothing found',\n    'notif.empty': 'No alerts — everything looks good',\n    'notif.quotaWarn': 'Usage of “{label}” reached {p}%',\n    'notif.quotaCritical': 'Usage of “{label}” reached {p}% — almost done',\n    'notif.quotaDone': 'Credit of “{label}” is exhausted',\n    'notif.expired': 'Key “{label}” has expired',\n    'notif.expiryWarn': '“{label}” expires within {d} days',\n    'notif.invalidChannel': 'Channel “{name}” failed its test',\n    'notif.manage': 'Manage',\n    'toast.saved': 'Saved', 'toast.deleted': 'Deleted', 'toast.error': 'Error',\n    'toast.netError': 'Network error',\n    'copy.curl': 'curl command copied', 'copy.env': 'Env variable copied',\n    'date.now': 'just now', 'date.min': '{n} min ago', 'date.hour': '{n} h ago', 'date.day': '{n} d ago',\n    'err.required': 'Please fill the required fields',\n    'confirm.title': 'Confirm', 'confirm.del': 'Delete',\n    'unit.req': 'req', 'unit.tok': 'tok', 'unit.usd': '$',\n  },\n};\nconst LOCALES = { fa: 'fa-IR', en: 'en-US' };\nfunction t(key, params) {\n  const L = I18N[UI_PREFS.lang] || I18N.fa;\n  let s = (L[key] != null ? L[key] : (I18N.en[key] != null ? I18N.en[key] : key));\n  if (params) for (const [k, v] of Object.entries(params)) s = s.split('{' + k + '}').join(String(v));\n  return s;\n}\n\n\n/* ============ provider presets (panel-side) ============\n   No per-provider icons — every preset uses the generic letterpress\n   mark (mark() falls back to the custom glyph). */\nconst PRESETS = {\n  /* --- major clouds --- */\n  openai:     { name: 'OpenAI',          baseUrl: 'https://api.openai.com/v1',                       type: 'openai',    color: '#10a37f', docs: 'platform.openai.com' },\n  anthropic:  { name: 'Anthropic',       baseUrl: 'https://api.anthropic.com',                       type: 'anthropic', color: '#d97757', docs: 'docs.anthropic.com' },\n  gemini:     { name: 'Google Gemini',   baseUrl: 'https://generativelanguage.googleapis.com/v1beta', type: 'gemini',    color: '#4285f4', docs: 'ai.google.dev' },\n  openrouter: { name: 'OpenRouter',      baseUrl: 'https://openrouter.ai/api',                       type: 'openai',    color: '#8b5cf6', docs: 'openrouter.ai' },\n  groq:       { name: 'Groq',            baseUrl: 'https://api.groq.com/openai',                      type: 'openai',    color: '#f55036', docs: 'console.groq.com' },\n  deepseek:   { name: 'DeepSeek',        baseUrl: 'https://api.deepseek.com/v1',                     type: 'openai',    color: '#4d6bfe', docs: 'deepseek.com' },\n  mistral:    { name: 'Mistral',        baseUrl: 'https://api.mistral.ai/v1',                       type: 'openai',    color: '#fa520f', docs: 'mistral.ai' },\n  xai:        { name: 'xAI (Grok)',      baseUrl: 'https://api.x.ai/v1',                             type: 'openai',    color: '#e2b714', docs: 'x.ai' },\n  together:   { name: 'Together',        baseUrl: 'https://api.together.xyz/v1',                     type: 'openai',    color: '#0f6fff', docs: 'together.ai' },\n  perplexity: { name: 'Perplexity',      baseUrl: 'https://api.perplexity.ai',                       type: 'openai',    color: '#20808d', docs: 'perplexity.ai' },\n  cohere:     { name: 'Cohere',          baseUrl: 'https://api.cohere.com/compatibility',            type: 'openai',    color: '#39594d', docs: 'cohere.com' },\n  /* --- fast / GPU clouds --- */\n  cerebras:   { name: 'Cerebras',        baseUrl: 'https://api.cerebras.ai/v1',                      type: 'openai',    color: '#f97316', docs: 'cloud.cerebras.ai' },\n  fireworks:  { name: 'Fireworks',       baseUrl: 'https://api.fireworks.ai/inference/v1',           type: 'openai',    color: '#ef4444', docs: 'fireworks.ai' },\n  sambanova:  { name: 'SambaNova',       baseUrl: 'https://api.sambanova.ai/v1',                     type: 'openai',    color: '#22c55e', docs: 'cloud.sambanova.ai' },\n  hyperbolic: { name: 'Hyperbolic',      baseUrl: 'https://api.hyperbolic.xyz/v1',                  type: 'openai',    color: '#a16207', docs: 'hyperbolic.xyz' },\n  novita:     { name: 'Novita',          baseUrl: 'https://api.novita.ai/v3/openai',                 type: 'openai',    color: '#14b8a6', docs: 'novita.ai' },\n  deepinfra:  { name: 'DeepInfra',       baseUrl: 'https://api.deepinfra.com/v1/openai',             type: 'openai',    color: '#6366f1', docs: 'deepinfra.com' },\n  nvidia:     { name: 'NVIDIA NIM',      baseUrl: 'https://integrate.api.nvidia.com/v1',            type: 'openai',    color: '#76b900', docs: 'build.nvidia.com' },\n  lepton:     { name: 'Lepton AI',       baseUrl: 'https://api.lepton.run/v1',                       type: 'openai',    color: '#f43f5e', docs: 'lepton.ai' },\n  baseten:    { name: 'Baseten',         baseUrl: 'https://api.baseten.co/v1',                      type: 'openai',    color: '#dc2626', docs: 'baseten.co' },\n  /* --- Chinese / international East --- */\n  siliconflow:{ name: 'SiliconFlow',     baseUrl: 'https://api.siliconflow.cn/v1',                   type: 'openai',    color: '#3b82f6', docs: 'siliconflow.cn' },\n  dashscope:  { name: 'Alibaba DashScope', baseUrl: 'https://dashscope-intl.aliyuncs.com/compatible-mode/v1', type: 'openai', color: '#f59e0b', docs: 'alibabacloud.com' },\n  glm:        { name: 'Z.ai GLM',        baseUrl: 'https://api.z.ai/api/paas/v4',                   type: 'openai',    color: '#8b5cf6', docs: 'z.ai' },\n  minimax:    { name: 'MiniMax',         baseUrl: 'https://api.minimax.io/v1',                      type: 'openai',    color: '#e11d48', docs: 'minimax.io' },\n  moonshot:   { name: 'Moonshot (Kimi)', baseUrl: 'https://api.moonshot.ai/v1',                     type: 'openai',    color: '#0ea5e9', docs: 'moonshot.ai' },\n  yi:         { name: 'Lingyi (01.AI)',  baseUrl: 'https://api.lingyiwanwu.com/v1',                 type: 'openai',    color: '#10b981', docs: 'lingyiwanwu.com' },\n  ppio:       { name: 'PPIO',             baseUrl: 'https://api.ppinfra.com/v3/openai',              type: 'openai',    color: '#f59e0b', docs: 'ppinfra.com' },\n  modelscope: { name: 'ModelScope',      baseUrl: 'https://api-inference.modelscope.cn/v1',        type: 'openai',    color: '#a855f7', docs: 'modelscope.cn' },\n  /* --- aggregators / community --- */\n  huggingface:{ name: 'Hugging Face',    baseUrl: 'https://router.huggingface.co/v1',               type: 'openai',    color: '#fbbf24', docs: 'huggingface.co' },\n  chutes:     { name: 'Chutes',          baseUrl: 'https://api.chutes.ai/v1',                       type: 'openai',    color: '#7c3aed', docs: 'chutes.ai' },\n  arliai:     { name: 'ArliAI',           baseUrl: 'https://api.arliai.com/v1',                      type: 'openai',    color: '#0891b2', docs: 'arliai.com' },\n  targon:     { name: 'Targon',           baseUrl: 'https://api.targon.com/v1',                     type: 'openai',    color: '#65a30d', docs: 'targon.com' },\n  abacus:     { name: 'Abacus AI',       baseUrl: 'https://router.abacus.ai/v1',                    type: 'openai',    color: '#e879f9', docs: 'abacus.ai' },\n  infermatic: { name: 'Infermatic',       baseUrl: 'https://api.infermatic.ai/v1',                  type: 'openai',    color: '#f59e0b', docs: 'infermatic.ai' },\n  ainet:      { name: 'AI.NET',          baseUrl: 'https://inference.api.ai.net/v1',               type: 'openai',    color: '#38bdf8', docs: 'ai.net' },\n  atlantis:   { name: 'Atlantis',        baseUrl: 'https://api.atlantis.cloud/v1',                 type: 'openai',    color: '#0ea5e9', docs: 'atlantis.cloud' },\n  mammuth:    { name: 'Mammuth',         baseUrl: 'https://api.mammuth.ai/v1',                      type: 'openai',    color: '#f472b6', docs: 'mammuth.ai' },\n  deltav:     { name: 'DeltaV',          baseUrl: 'https://api.deltav.ai/v1',                       type: 'openai',    color: '#22d3ee', docs: 'deltav.ai' },\n  liquid:     { name: 'Liquid AI',       baseUrl: 'https://api.liquid.ai/v1',                       type: 'openai',    color: '#0284c7', docs: 'liquid.ai' },\n  ovh:        { name: 'OVH AI Endpoints', baseUrl: 'https://oai.endpoints.ai.cloud.ovh.net/v1',      type: 'openai',    color: '#3b82f6', docs: 'endpoints.ai.cloud.ovh.net' },\n  /* --- special --- */\n  pollinations:{ name: 'Pollinations (رایگان، بدون کلید)', baseUrl: 'https://text.pollinations.ai/openai', type: 'openai', color: '#34d399', docs: 'pollinations.ai', free: true },\n  cfworkers:  { name: 'Cloudflare Workers AI', baseUrl: 'https://workers.ai',                      type: 'workers',   color: '#f6821f', docs: 'developers.cloudflare.com/workers-ai', free: true },\n  llamaapi:    { name: 'Llama API',      baseUrl: 'https://api.llama-api.com/v1',                  type: 'openai',    color: '#0866ff', docs: 'llama-api.com' },\n  recraft:     { name: 'Recraft (تصویر)', baseUrl: 'https://external.api.recraft.ai/v1',            type: 'openai',    color: '#e11d48', docs: 'recraft.ai' },\n  ollama:     { name: 'Ollama (محلی)',   baseUrl: 'http://localhost:11434/v1',                      type: 'openai',    color: '#a3a3a3', docs: 'ollama.com' },\n  lmstudio:   { name: 'LM Studio (محلی)', baseUrl: 'http://localhost:1234/v1',                     type: 'openai',    color: '#94a3b8', docs: 'lmstudio.ai' },\n  custom:     { name: 'سفارشی',          baseUrl: '',                                                type: 'openai',    color: '#6d5cff', docs: '' },\n};\n\nfunction guessPreset(baseUrl) {\n  try {\n    const h = new URL(baseUrl).hostname;\n    for (const [id, p] of Object.entries(PRESETS)) {\n      if (id === 'custom') continue;\n      if (id === 'xai' && h.includes('api.x.ai')) return id;\n      else if (id === 'gemini' && h.includes('generativelanguage')) return id;\n      else if (id === 'glm' && (h.includes('bigmodel') || h.includes('z.ai'))) return id;\n      else if (id === 'pollinations' && h.includes('pollinations')) return id;\n      else if (id === 'cfworkers' && h.includes('workers.ai')) return id;\n      else if (id !== 'xai' && id !== 'gemini' && h.includes(id)) return id;\n    }\n  } catch {}\n  return 'custom';\n}\nconst ACCENTS = ['#6d5cff', '#10a37f', '#d97757', '#4285f4', '#f55036', '#fa520f', '#e2b714', '#0f6fff', '#8b5cf6', '#20808d'];\n\n\n/* ============ custom SVG icon set (stroke, 24px grid) — ApiPad style ============ */\nconst IC = {\n  logo:`<defs><linearGradient id=\"lg1\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"#6D4CFF\"/><stop offset=\"1\" stop-color=\"#22D3EE\"/></linearGradient></defs>\n    <rect x=\"2\" y=\"2\" width=\"60\" height=\"60\" rx=\"15\" fill=\"url(#lg1)\"/>\n    <path fill=\"#fff\" fill-rule=\"evenodd\" d=\"M23 21.6 32.2 26.9v10.6L23 42.8l-9.2-5.3V26.9L23 21.6Zm0 3.7a6.7 6.7 0 1 0 0 13.4 6.7 6.7 0 0 0 0-13.4Z\"/>\n    <rect x=\"30\" y=\"29.4\" width=\"23\" height=\"5.2\" rx=\"2.6\" fill=\"#fff\"/>\n    <rect x=\"43.5\" y=\"34.6\" width=\"3.4\" height=\"8.2\" rx=\"1.7\" fill=\"#fff\"/>\n    <rect x=\"37.4\" y=\"34.6\" width=\"3.4\" height=\"5.6\" rx=\"1.7\" fill=\"#fff\"/>\n    <path fill=\"#fff\" d=\"m46.5 9.5 1.5 3.9 3.9 1.5-3.9 1.5-1.5 3.9-1.5-3.9-3.9-1.5 3.9-1.5 1.5-3.9Z\"/>`,\n  dashboard:`<rect x=\"3.5\" y=\"3.5\" width=\"7\" height=\"7\" rx=\"1.8\"/><rect x=\"13.5\" y=\"3.5\" width=\"7\" height=\"7\" rx=\"1.8\"/>\n    <rect x=\"3.5\" y=\"13.5\" width=\"7\" height=\"7\" rx=\"1.8\"/><rect x=\"13.5\" y=\"13.5\" width=\"7\" height=\"7\" rx=\"1.8\"/>`,\n  keys:`<circle cx=\"7.5\" cy=\"15.5\" r=\"4.3\"/><path d=\"M11.8 15.5H20.7M17.2 15.5v3.6M20.7 15.5v2.7\"/>`,\n  settings:`<path d=\"M4 7.5h9.5M18.6 7.5H20M4 16.5h4.5M13.6 16.5H20\"/><circle cx=\"16\" cy=\"7.5\" r=\"2.6\"/><circle cx=\"11\" cy=\"16.5\" r=\"2.6\"/>`,\n  search:`<circle cx=\"11\" cy=\"11\" r=\"6.6\"/><path d=\"m16.2 16.2 4.8 4.8\"/>`,\n  plus:`<path d=\"M12 5v14M5 12h14\"/>`,\n  zap:`<path d=\"M13 2.5 4.5 13.5h6L10.5 21.5 19.5 10.5h-6L13 2.5Z\"/>`,\n  copy:`<rect x=\"9\" y=\"9\" width=\"11.5\" height=\"11.5\" rx=\"2.5\"/><path d=\"M5.5 15H4.8A2.3 2.3 0 0 1 2.5 12.7V4.8a2.3 2.3 0 0 1 2.3-2.3h7.9a2.3 2.3 0 0 1 2.3 2.3v.7\"/>`,\n  check:`<path d=\"m4.5 12.5 5 5 10-11\"/>`,\n  x:`<path d=\"M6 6 18 18M18 6 6 18\"/>`,\n  sun:`<circle cx=\"12\" cy=\"12\" r=\"4.2\"/><path d=\"M12 2.5v2.2M12 19.3v2.2M2.5 12h2.2M19.3 12h2.2M5.3 5.3l1.6 1.6M17.1 17.1l1.6 1.6M18.7 5.3l-1.6 1.6M6.9 17.1l-1.6 1.6\"/>`,\n  moon:`<path d=\"M20.6 13.6A8.6 8.6 0 1 1 10.4 3.4a7 7 0 0 0 10.2 10.2Z\"/>`,\n  globe:`<circle cx=\"12\" cy=\"12\" r=\"8.7\"/><path d=\"M3.3 12h17.4M12 3.3c2.6 2.4 4 5.4 4 8.7s-1.4 6.3-4 8.7c-2.6-2.4-4-5.4-4-8.7s1.4-6.3 4-8.7Z\"/>`,\n  lock:`<rect x=\"4.5\" y=\"10.5\" width=\"15\" height=\"10\" rx=\"2.5\"/><path d=\"M8 10.5V7.8a4 4 0 0 1 8 0v2.7\"/><path d=\"M12 14.5v2.5\"/>`,\n  eye:`<path d=\"M2.4 12S6 5.4 12 5.4 21.6 12 21.6 12 18 18.6 12 18.6 2.4 12 2.4 12Z\"/><circle cx=\"12\" cy=\"12\" r=\"3.1\"/>`,\n  trash:`<path d=\"M4 7h16M9.5 7V4.6h5V7M6.3 7l.9 13.1h9.6L17.7 7M10 11v5.5M14 11v5.5\"/>`,\n  pencil:`<path d=\"M16.8 3.2a2.9 2.9 0 0 1 4 4L7.5 20.5 2.5 22l1.5-5L16.8 3.2Z\"/>`,\n  refresh:`<path d=\"M20.5 12a8.5 8.5 0 0 1-14.9 5.6L3.5 15.4M3.5 12a8.5 8.5 0 0 1 14.9-5.6l2.1 2.2\"/><path d=\"M20.8 3.6v5h-5M3.2 20.4v-5h5\"/>`,\n  download:`<path d=\"M12 3.5v11.4m0 0 4.6-4.6M12 14.9l-4.6-4.6\"/><path d=\"M4.5 17.2v2.1a2.2 2.2 0 0 0 2.2 2.2h10.6a2.2 2.2 0 0 0 2.2-2.2v-2.1\"/>`,\n  upload:`<path d=\"M12 15.2V3.8m0 0 4.6 4.6M12 3.8 7.4 8.4\"/><path d=\"M4.5 17.2v2.1a2.2 2.2 0 0 0 2.2 2.2h10.6a2.2 2.2 0 0 0 2.2-2.2v-2.1\"/>`,\n  chevron:`<path d=\"m6.5 9.5 5.5 5.5 5.5-5.5\"/>`,\n  external:`<path d=\"M13.8 4.5h6v6M19.8 4.5l-9.4 9.4\"/><path d=\"M19.5 14.5v4.4a2.1 2.1 0 0 1-2.1 2.1H6.1a2.1 2.1 0 0 1-2.1-2.1V7.6a2.1 2.1 0 0 1 2.1-2.1h4.4\"/>`,\n  alert:`<path d=\"M12 3 2.8 19.6h18.4L12 3Z\"/><path d=\"M12 9.6v4.6M12 17.4h.02\"/>`,\n  info:`<circle cx=\"12\" cy=\"12\" r=\"8.7\"/><path d=\"M12 11v5.4M12 7.7h.02\"/>`,\n  sparkle:`<path d=\"M11 3.5 12.6 8l4.5 1.6-4.5 1.6L11 15.7 9.4 11.2 4.9 9.6 9.4 8 11 3.5Z\"/><path d=\"m18 14.5.9 2.4 2.4.9-2.4.9-.9 2.4-.9-2.4-2.4-.9 2.4-.9.9-2.4Z\"/>`,\n  command:`<path d=\"M18 3a3 3 0 0 0-3 3v12a3 3 0 1 0 3-3H6a3 3 0 1 0 3 3V6a3 3 0 1 0-3 3h12a3 3 0 0 0 3-3 3 3 0 0 0-3-3z\"/>`,\n  filter:`<path d=\"M3.5 5h17l-6.4 7.7v5.1l-4.2 2.3v-7.4L3.5 5Z\"/>`,\n  activity:`<path d=\"M3 12h4l3-7.5 4 15 3-7.5h4\"/>`,\n  shield:`<path d=\"m12 2.8 8 3v6.1c0 4.5-3.1 7.6-8 9.3-4.9-1.7-8-4.8-8-9.3V5.8l8-3Z\"/><path d=\"m8.8 11.8 2.3 2.3 4.1-4.4\"/>`,\n  palette:`<path d=\"M12 3a9 9 0 0 0 0 18h1.2a2 2 0 0 0 0-4H12a1.6 1.6 0 0 1 0-3.2h5.2a3.8 3.8 0 0 0 3.8-3.8C21 6.1 17 3 12 3Z\"/><circle cx=\"7.6\" cy=\"10.2\" r=\"1.15\" fill=\"currentColor\" stroke=\"none\"/><circle cx=\"11\" cy=\"7\" r=\"1.15\" fill=\"currentColor\" stroke=\"none\"/><circle cx=\"15.6\" cy=\"7.8\" r=\"1.15\" fill=\"currentColor\" stroke=\"none\"/>`,\n  key2:`<circle cx=\"8\" cy=\"8\" r=\"4.5\"/><path d=\"M11.2 11.2 20.5 20.5M17.2 17.2l2.2-2.2M14.5 14.5l2.2-2.2\"/>`,\n  bell:`<path d=\"M18.2 9a6.2 6.2 0 1 0-12.4 0c0 5.6-2.1 7.1-2.1 7.1h16.6s-2.1-1.5-2.1-7.1\"/><path d=\"M10.1 19.9a2 2 0 0 0 3.8 0\"/>`,\n  gauge:`<path d=\"M4.5 17.2a8.6 8.6 0 1 1 15 0\"/><path d=\"m12 16.8 3.6-5.4\"/><circle cx=\"12\" cy=\"16.8\" r=\"1.3\"/>`,\n  wallet:`<path d=\"M4.5 8a2.2 2.2 0 0 1 2.2-2.2h10.6A2.2 2.2 0 0 1 19.5 8v8.3a2.2 2.2 0 0 1-2.2 2.2H6.7a2.2 2.2 0 0 1-2.2-2.2V8Z\"/><path d=\"M4.5 9.5V6.9A1.9 1.9 0 0 1 6.4 5h8.9\"/><path d=\"M16 13.3h3\"/>`,\n  panel:`<rect x=\"3.5\" y=\"4.5\" width=\"17\" height=\"15\" rx=\"2.6\"/><path d=\"M9.6 4.5v15\"/>`,\n  calendar:`<rect x=\"3.5\" y=\"5\" width=\"17\" height=\"15.5\" rx=\"2.6\"/><path d=\"M8 3v4M16 3v4M3.5 10.5h17\"/><path d=\"M8 14.5h2.5M13.5 14.5H16M8 17.5h2.5\"/>`,\n  layers:`<path d=\"m12 3 9 4.9-9 4.9-9-4.9L12 3Z\"/><path d=\"m3.6 12.3 8.4 4.6 8.4-4.6M3.6 16.7l8.4 4.6 8.4-4.6\"/>`,\n  model:`<path d=\"M4.5 7.5h15v11a1.8 1.8 0 0 1-1.8 1.8H6.3a1.8 1.8 0 0 1-1.8-1.8v-11Z\"/><path d=\"M8.5 10.5h7M8.5 14h7M8.5 17.5h4\"/>`,\n  tag:`<path d=\"M3.5 12.5V4.5a1 1 0 0 1 1-1h8l8 8-8 8-8-8Z\"/><circle cx=\"8\" cy=\"8\" r=\"1.4\"/>`,\n  percent:`<path d=\"M19 5 5 19\"/><circle cx=\"7.5\" cy=\"7.5\" r=\"2.5\"/><circle cx=\"16.5\" cy=\"16.5\" r=\"2.5\"/>`,\n  history:`<path d=\"M3.5 12a8.5 8.5 0 1 1 2.5 6M3.5 12V7.5M3.5 12h4.5\"/><path d=\"M12 7.5V12l3.3 2\"/>`,\n  list:`<path d=\"M8.5 6.2H21M8.5 12H21M8.5 17.8H21\"/><circle cx=\"4\" cy=\"6.2\" r=\"1.1\" fill=\"currentColor\" stroke=\"none\"/><circle cx=\"4\" cy=\"12\" r=\"1.1\" fill=\"currentColor\" stroke=\"none\"/><circle cx=\"4\" cy=\"17.8\" r=\"1.1\" fill=\"currentColor\" stroke=\"none\"/>`,\n  server:`<rect x=\"3.5\" y=\"4\" width=\"17\" height=\"7\" rx=\"1.6\"/><rect x=\"3.5\" y=\"13\" width=\"17\" height=\"7\" rx=\"1.6\"/><path d=\"M7 7.5h.02M7 16.5h.02M11 7.5h4M11 16.5h4\"/>`,\n  book:`<path d=\"M4 5.5A2 2 0 0 1 6 3.5h14v15H6a2 2 0 0 0-2 2v-15Z\"/><path d=\"M4 18.5a2 2 0 0 1 2-2h14\"/>`,\n  chart:`<path d=\"M4 20h16M7 16v-5M12 16V6M17 16v-8\"/>`,\n  coins:`<circle cx=\"9\" cy=\"9\" r=\"5.2\"/><path d=\"M15.2 6.3a5.2 5.2 0 1 1-6.4 8.6M12.5 14.5h8M17 17.5v3\"/>`,\n  exchange:`<path d=\"M4 8h13l-3.4-3.4M20 16H7l3.4 3.4\"/>`,\n  clock:`<circle cx=\"12\" cy=\"12\" r=\"8.7\"/><path d=\"M12 6.8V12l3.6 2.1\"/>`,\n  off:`<path d=\"M3.5 12S7 5.4 12 5.4c1.4 0 2.6.4 3.7 1M20.5 12s-.7 1.3-2 2.7M19.8 4.2 4.2 19.8\"/><path d=\"M10.4 10.4a3.1 3.1 0 0 0 4.3 4.3\"/>`,\n  menu:`<path d=\"M4 7h16M4 12h16M4 17h16\"/>`,\n  logout:`<path d=\"M14 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h8\"/><path d=\"m17 8 4 4-4 4M21 12H10\"/>`,\n  send:`<path d=\"M21 3 10.5 13.5M21 3l-7 18-3.5-7.5L3 10l18-7Z\"/>`,\n  save:`<path d=\"M5 4.5h11L19.5 8v11a1.5 1.5 0 0 1-1.5 1.5H5A1.5 1.5 0 0 1 3.5 19V6A1.5 1.5 0 0 1 5 4.5Z\"/><path d=\"M8 4.5v5h7v-5M8 19v-5h8v5\"/>`,\n  play:`<path d=\"M6 4.5v15L20 12 6 4.5Z\"/>`,\n  users:`<circle cx=\"9\" cy=\"8.5\" r=\"3.2\"/><path d=\"M3.5 19.5c0-3 2.5-5.2 5.5-5.2s5.5 2.2 5.5 5.2\"/><path d=\"M15.5 5.8a3.2 3.2 0 0 1 0 5.5M17.5 14.6c1.7.7 3 2.3 3 4.4\"/>`,\n  network:`<circle cx=\"12\" cy=\"5\" r=\"2.4\"/><circle cx=\"5\" cy=\"18\" r=\"2.4\"/><circle cx=\"19\" cy=\"18\" r=\"2.4\"/><path d=\"M12 7.4 5.8 15.8M12 7.4l6.2 8.4M7.4 18h9.2\"/>`,\n  dot:`<circle cx=\"12\" cy=\"12\" r=\"4\" fill=\"currentColor\" stroke=\"none\"/>`,\n  cube:`<path d=\"m12 3 8 4.5v9L12 21l-8-4.5v-9L12 3Z\"/><path d=\"m4 7.5 8 4.5 8-4.5M12 12v9\"/>`,\n  fire:`<path d=\"M12 3s5 4 5 9a5 5 0 0 1-10 0c0-2 1-3.5 2-4.5 0 2 1 3 2 3 0-3 1-6 1-7.5Z\"/>`,\n};\nfunction icon(name, size) {\n  const inner = IC[name] || IC.info;\n  const vb = name === 'logo' ? '0 0 64 64' : '0 0 24 24';\n  const s = size ? `width=\"${size}\" height=\"${size}\"` : '';\n  return `<svg viewBox=\"${vb}\" ${s} fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\">${inner}</svg>`;\n}\n/* ============ provider marks (custom solid glyphs) ============ */\nconst MARKS = {\n  openai:`<path d=\"M12 2.6 20.1 7.3v9.4L12 21.4 3.9 16.7V7.3L12 2.6Zm0 3.1L6.7 8.7v6.6l5.3 3 5.3-3V8.7L12 5.7Z\" fill-rule=\"evenodd\"/><circle cx=\"12\" cy=\"12\" r=\"3\" />`,\n  anthropic:`<path d=\"M13.3 4.5 20 19.5h-4.1l-1.2-3h-5.4l-1.2 3H4l6.7-15h2.6Zm-1.3 5-1.5 3.7h3L12 9.5Z\" fill-rule=\"evenodd\"/>`,\n  gemini:`<path d=\"M12 2.8c.9 4.6 4.6 8.3 9.2 9.2-4.6.9-8.3 4.6-9.2 9.2-.9-4.6-4.6-8.3-9.2-9.2 4.6-.9 8.3-4.6 9.2-9.2Z\"/>`,\n  openrouter:`<circle cx=\"12\" cy=\"12\" r=\"3.4\"/><ellipse rx=\"9.3\" ry=\"4.2\" transform=\"rotate(-24 12 12)\"/><circle cx=\"19.5\" cy=\"8\" r=\"1.6\" fill=\"currentColor\" stroke=\"none\"/>`,\n  groq:`<path d=\"M13.2 2.6 4.3 13.8h6.1l-.9 7.6 8.9-11.2h-6.1l.9-7.6Z\"/>`,\n  deepseek:`<path d=\"M12 3.2c-4.9 0-8.8 3.7-8.8 8.3 0 2.6 1.3 5 3.4 6.6l1.3-1.8a6 6 0 0 1-2.3-4.8c0-3.4 2.9-6.1 6.4-6.1 1.7 0 3.2.6 4.3 1.6l1.2-1.9A8.9 8.9 0 0 0 12 3.2Z\"/><path d=\"M17.4 6.3 16.2 8.2a6.2 6.2 0 0 1 1.3 3.3l2.2-.9a8.4 8.4 0 0 0-2.3-4.3ZM12 9.3a2.9 2.9 0 0 0-1.5 5.4l1.5-2.3 1.5 2.3a2.9 2.9 0 0 0-1.5-5.4Z\"/>`,\n  mistral:`<rect x=\"3\" y=\"3\" width=\"5\" height=\"5\" rx=\"1.2\"/><rect x=\"16\" y=\"3\" width=\"5\" height=\"5\" rx=\"1.2\" fill=\"currentColor\" opacity=\".45\" stroke=\"none\"/><rect x=\"9.5\" y=\"3\" width=\"5\" height=\"5\" rx=\"1.2\"/><rect x=\"3\" y=\"9.5\" width=\"5\" height=\"5\" rx=\"1.2\"/><rect x=\"9.5\" y=\"9.5\" width=\"5\" height=\"5\" rx=\"1.2\"/><rect x=\"16\" y=\"9.5\" width=\"5\" height=\"5\" rx=\"1.2\" fill=\"currentColor\" opacity=\".45\" stroke=\"none\"/><rect x=\"3\" y=\"16\" width=\"5\" height=\"5\" rx=\"1.2\" fill=\"currentColor\" opacity=\".45\" stroke=\"none\"/><rect x=\"9.5\" y=\"16\" width=\"5\" height=\"5\" rx=\"1.2\"/><rect x=\"16\" y=\"16\" width=\"5\" height=\"5\" rx=\"1.2\" fill=\"currentColor\" opacity=\".45\" stroke=\"none\"/>`,\n  xai:`<path d=\"M3.5 3.5 10.6 12 3.5 20.5h4L12 14.4l4.5 6.1h4L13.4 12l7.1-8.5h-4L12 9.6 7.5 3.5h-4Z\"/>`,\n  together:`<path d=\"M12 2.8 20.5 7.6v8.8L12 21.2 3.5 16.4V7.6L12 2.8Zm0 3L6.3 9v6L12 18.2 17.7 15V9L12 5.8Z\" fill-rule=\"evenodd\"/><path d=\"M12 9.2l3.2 1.8v3.4L12 16.2l-3.2-1.8V11L12 9.2Z\"/>`,\n  perplexity:`<path d=\"M12 2.6 20.1 7.3v9.4L12 21.4 3.9 16.7V7.3L12 2.6Zm0 5.2a4.2 4.2 0 1 0 0 8.4 4.2 4.2 0 0 0 0-8.4Z\" fill-rule=\"evenodd\"/><circle cx=\"12\" cy=\"12\" r=\"1.4\" fill=\"currentColor\" stroke=\"none\"/>`,\n  cohere:`<path d=\"M4.5 4.5v15c4.5 0 6.8-2.2 6.8-5.4 0-2.5-1.6-4-3.9-4.4 2.1-.5 3.4-1.9 3.4-3.6 0-3.3-3.3-5.3-6.3-1.6Z\" transform=\"translate(1.5 0)\"/><path d=\"M12.5 19.5h4.2c2.7 0 4.3-1.6 4.3-3.9 0-2.2-1.6-3.8-4.3-3.8h-4.2Z\"/>`,\n  ollama:`<rect x=\"5\" y=\"3.5\" width=\"3.4\" height=\"6\" rx=\"1.5\"/><rect x=\"15.6\" y=\"3.5\" width=\"3.4\" height=\"6\" rx=\"1.5\"/><path d=\"M12 6.5c4.3 0 7.2 3.1 7.2 7.1 0 4.3-3.1 6.9-7.2 6.9s-7.2-2.6-7.2-6.9c0-4 2.9-7.1 7.2-7.1Z\"/><circle cx=\"9.4\" cy=\"13\" r=\"1.1\" fill=\"currentColor\" stroke=\"none\"/><circle cx=\"14.6\" cy=\"13\" r=\"1.1\" fill=\"currentColor\" stroke=\"none\"/>`,\n  custom:`<path d=\"M9.3 3.5H6a2.5 2.5 0 0 0-2.5 2.5v3.3a2.5 2.5 0 0 0 2.5 2.5h1.4v4.4a2.2 2.2 0 0 0 4.4 0v-4.4h1a2.5 2.5 0 0 0 2.5-2.5V6a2.5 2.5 0 0 0-2.5-2.5h-3.5Z\" transform=\"translate(2 1)\"/>`,\n  azure:`<path d=\"M13.5 4 6.5 20h-3L3 16.8 9.5 4h4ZM18 4l-6.9 16h4.4L21.5 4H18Z\"/>`,\n};\nfunction mark(preset, size) {\n  const inner = MARKS[preset] || MARKS.custom;\n  const s = size ? `width=\"${size}\" height=\"${size}\"` : '';\n  return `<svg viewBox=\"0 0 24 24\" ${s} fill=\"currentColor\" stroke=\"currentColor\" stroke-width=\"1.1\" stroke-linejoin=\"round\" aria-hidden=\"true\">${inner}</svg>`;\n}\n\n\n/* ============ API Router admin — core, chrome, auth, dashboard ============ */\n'use strict';\n\n/* ---------- tiny helpers ---------- */\nconst $ = s => document.querySelector(s);\nconst $$ = s => [...document.querySelectorAll(s)];\nconst esc = v => String(v ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;').replace(/'/g,'&#39;');\nconst uid = () => (crypto.randomUUID ? crypto.randomUUID().replace(/-/g,'').slice(0,12) : Date.now().toString(36)+Math.random().toString(36).slice(2,10));\nconst debounce = (fn, ms) => { let h; return (...a) => { clearTimeout(h); h = setTimeout(() => fn(...a), ms); }; };\nconst nowISO = () => new Date().toISOString();\n\n/* ---------- local prefs ---------- */\nconst PREFS_KEY = 'gatepad.prefs.v1';\nconst DEFAULT_PREFS = { lang:'fa', theme:'dark', accent:'#6d5cff', zoom:1, motion:true, sidebar:'full', collapsed:[] };\nlet UI_PREFS = { ...DEFAULT_PREFS, ...(jsonLS(PREFS_KEY) || {}) };\nfunction jsonLS(k, v) { try { if (v === undefined) return JSON.parse(localStorage.getItem(k)); localStorage.setItem(k, JSON.stringify(v)); } catch { return null; } }\nfunction savePrefs() { jsonLS(PREFS_KEY, UI_PREFS); }\n\n/* ---------- global state ---------- */\nconst APP_VERSION = '2.0.0';\nlet STATE = {\n  authed: false, needSetup: false, passMode: 'stored',\n  site: { name: 'API Router', tagline: '' },\n  providers: [], keys: [], models: [], overrides: {},\n  stats: null, logs: null, logsFilters: { page: 1, perPage: 20 },\n  settings: null, leaderboard: null,\n};\nconst RT = { view: 'dashboard', range: 14, usageGroup: 'key', loading: new Set() };\n\n/* ---------- i18n helpers ---------- */\nconst LOCALE = () => LOCALES[UI_PREFS.lang] || 'fa-IR';\nfunction fmtNum(n) { try { return new Intl.NumberFormat(LOCALE()).format(Number(n)||0); } catch { return String(n||0); } }\nfunction fmtCost(n, digits) {\n  const v = Number(n)||0;\n  const d = digits != null ? digits : (Math.abs(v) >= 1 ? 2 : 4);\n  try { return new Intl.NumberFormat('en-US', { minimumFractionDigits: d, maximumFractionDigits: d }).format(v); } catch { return v.toFixed(d); }\n}\nfunction fmtDate(iso) {\n  if (!iso) return t('common.none');\n  try { return new Intl.DateTimeFormat(LOCALE(), { year:'numeric', month:'short', day:'numeric' }).format(new Date(iso)); } catch { return ''; }\n}\nfunction fmtDateTime(iso) {\n  if (!iso) return t('common.none');\n  try { return new Intl.DateTimeFormat(LOCALE(), { year:'2-digit', month:'2-digit', day:'2-digit', hour:'2-digit', minute:'2-digit' }).format(new Date(iso)); } catch { return ''; }\n}\nfunction relTime(iso) {\n  if (!iso) return '';\n  const d = Date.now() - new Date(iso).getTime();\n  if (d < 60e3) return t('date.now');\n  if (d < 3600e3) return t('date.min', { n: Math.max(1, Math.floor(d/60e3)) });\n  if (d < 86400e3) return t('date.hour', { n: Math.floor(d/3600e3) });\n  if (d < 30*86400e3) return t('date.day', { n: Math.floor(d/86400e3) });\n  return fmtDate(iso);\n}\nfunction dayLabel(day) {\n  try {\n    const d = new Date(day + 'T12:00:00');\n    return new Intl.DateTimeFormat(LOCALE(), { month: 'short', day: 'numeric' }).format(d);\n  } catch { return day; }\n}\n\n/* ---------- copy ---------- */\nasync function copyText(txt) {\n  if (!txt) return false;\n  try { await navigator.clipboard.writeText(txt); return true; }\n  catch {\n    try {\n      const ta = document.createElement('textarea');\n      ta.value = txt; ta.style.cssText = 'position:fixed;opacity:0;top:-999px';\n      document.body.appendChild(ta); ta.select();\n      const ok = document.execCommand('copy');\n      ta.remove(); return ok;\n    } catch { return false; }\n  }\n}\n\n/* ---------- API ---------- */\nasync function api(path, method, body) {\n  try {\n    const res = await fetch('/api/admin' + path, {\n      method: method || 'GET',\n      headers: { 'Content-Type': 'application/json', 'X-API-Panel-Admin': '1' },\n      credentials: 'same-origin',\n      body: body !== undefined ? JSON.stringify(body) : undefined,\n    });\n    if (res.status === 401) { showAuth('login'); throw new Error('unauthorized'); }\n    const j = await res.json().catch(() => ({}));\n    if (!res.ok) {\n      const err = new Error(j.error || ('HTTP ' + res.status));\n      err.data = j; err.status = res.status;\n      throw err;\n    }\n    return j;\n  } catch (e) {\n    if (e.message === 'unauthorized' || e.message === 'Failed to fetch' && false) throw e;\n    if (e.name === 'TypeError') { toast(t('toast.netError'), { type:'bad', icon:'alert' }); throw e; }\n    throw e;\n  }\n}\n\n/* ---------- toasts ---------- */\nfunction toast(msg, opts = {}) {\n  const root = $('#toastRoot');\n  const el = document.createElement('div');\n  el.className = 'toast ' + (opts.type || 'info');\n  el.innerHTML = `<span class=\"t-ic\">${icon(opts.icon || 'info', 13)}</span><span class=\"t-txt\">${esc(msg)}</span><button class=\"t-x\">${icon('x', 11)}</button>`;\n  root.appendChild(el);\n  const close = () => { el.classList.add('out'); setTimeout(() => el.remove(), 260); };\n  el.querySelector('.t-x').onclick = close;\n  if (opts.timeout !== 0) setTimeout(close, opts.timeout || 3400);\n  return el;\n}\nfunction toastDone(msg) { toast(msg, { type: 'ok', icon: 'check' }); }\nfunction toastErr(msg) { toast(msg || t('toast.error'), { type: 'bad', icon: 'alert' }); }\n\n/* ---------- confirm modal ---------- */\nfunction confirmDialog({ title, text, okLabel, danger, icon: ic }) {\n  return new Promise(resolve => {\n    const backdrop = document.createElement('div');\n    backdrop.className = 'modal-backdrop';\n    backdrop.innerHTML = `\n      <div class=\"modal\" style=\"max-width:420px\">\n        <div class=\"modal-body\" style=\"padding-top:22px\">\n          <div class=\"confirm-ic\">${icon(ic || 'alert', 23)}</div>\n          <div class=\"confirm-text\">${text}</div>\n        </div>\n        <div class=\"modal-acts\">\n          <button class=\"btn\" data-act=\"no\">${icon('x',14)} ${esc(t('actions.cancel'))}</button>\n          <button class=\"btn ${danger === false ? 'primary' : 'danger'}\" data-act=\"yes\">${icon('check',14)} ${esc(okLabel || t('confirm.del'))}</button>\n        </div>\n      </div>`;\n    document.body.appendChild(backdrop);\n    const done = v => { backdrop.remove(); resolve(v); };\n    backdrop.querySelector('[data-act=\"no\"]').onclick = () => done(false);\n    backdrop.querySelector('[data-act=\"yes\"]').onclick = () => done(true);\n    backdrop.onclick = e => { if (e.target === backdrop) done(false); };\n  });\n}\nfunction closeModal() { const b = $('.modal-backdrop'); if (b) b.remove(); }\nfunction openModal(html, wide) {\n  closeModal();\n  const backdrop = document.createElement('div');\n  backdrop.className = 'modal-backdrop';\n  backdrop.innerHTML = `<div class=\"modal ${wide ? 'wide' : ''}\">${html}</div>`;\n  document.body.appendChild(backdrop);\n  backdrop.onclick = e => { if (e.target === backdrop) closeModal(); };\n  const x = backdrop.querySelector('.modal-x');\n  if (x) x.onclick = closeModal;\n  return backdrop;\n}\n\n/* ---------- appearance ---------- */\nfunction hexLum(hex) {\n  const m = /^#?([0-9a-f]{6})$/i.exec(hex || ''); if (!m) return 0;\n  const n = parseInt(m[1], 16);\n  const f = c => { c/=255; return c<=.03928 ? c/12.92 : Math.pow((c+.055)/1.055, 2.4); };\n  return .2126*f((n>>16)&255) + .7152*f((n>>8)&255) + .0722*f(n&255);\n}\nfunction applyAppearance() {\n  let theme = UI_PREFS.theme;\n  if (theme === 'auto') theme = matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';\n  const root = document.documentElement;\n  root.dataset.theme = theme;\n  root.dataset.motion = UI_PREFS.motion ? 'on' : 'off';\n  root.lang = UI_PREFS.lang;\n  root.dir = UI_PREFS.lang === 'fa' ? 'rtl' : 'ltr';\n  root.style.setProperty('--accent', UI_PREFS.accent || '#6d5cff');\n  root.style.setProperty('--on-accent', hexLum(UI_PREFS.accent) > .55 ? '#0d1020' : '#ffffff');\n  root.style.fontSize = Math.round(16 * (UI_PREFS.zoom || 1)) + 'px';\n}\nmatchMedia('(prefers-color-scheme: light)').addEventListener('change', () => { if (UI_PREFS.theme === 'auto') applyAppearance(); });\n\n/* ---------- auth ---------- */\nfunction showAuth(mode) {\n  STATE.authed = false;\n  const ov = $('#authOverlay'), app = $('#appRoot');\n  app.hidden = true; ov.hidden = false;\n  $('#authLogo').innerHTML = icon('logo');\n  const errEl = $('#authError'); errEl.hidden = true;\n  const passEl = $('#authPass'); passEl.value = '';\n  if (mode === 'setup') {\n    $('#authTitle').textContent = t('setup.title');\n    $('#authSub').textContent = t('setup.sub');\n    $('#authBtn').textContent = t('setup.btn');\n  } else {\n    $('#authTitle').textContent = t('login.title');\n    $('#authSub').textContent = STATE.passMode === 'env' ? t('setup.envNote') : t('login.sub');\n    $('#authBtn').textContent = t('login.btn');\n  }\n  ov.dataset.mode = mode;\n  setTimeout(() => passEl.focus(), 60);\n}\nfunction hideAuth() { $('#authOverlay').hidden = true; $('#appRoot').hidden = false; }\n\nasync function handleAuthSubmit(e) {\n  e.preventDefault();\n  const ov = $('#authOverlay');\n  const mode = ov.dataset.mode || 'login';\n  const pass = $('#authPass').value;\n  const errEl = $('#authError');\n  const btn = $('#authBtn');\n  btn.disabled = true;\n  try {\n    let j;\n    if (mode === 'setup') {\n      if (pass.length < 8) { errEl.textContent = t('setup.short'); errEl.hidden = false; return; }\n      j = await api('/setup', 'POST', { password: pass });\n    } else {\n      j = await api('/login', 'POST', { password: pass });\n    }\n    STATE.authed = true;\n    await boot();\n  } catch (err) {\n    errEl.textContent = err.data && err.data.error === 'rate_limited' ? t('login.locked')\n      : err.data && err.data.error === 'wrong_password' ? t('login.wrong')\n      : err.data && err.data.error === 'too_short' ? t('setup.short')\n      : (err.message === 'unauthorized' ? '' : t('login.err.generic'));\n    if (errEl.textContent) errEl.hidden = false;\n    $('#authForm').classList.add('shake');\n    setTimeout(() => $('#authForm').classList.remove('shake'), 420);\n  } finally { btn.disabled = false; }\n}\n\n/* ---------- bootstrap ---------- */\nasync function boot() {\n  hideAuth();\n  renderChrome();\n  await Promise.all([loadProviders(), loadKeys()]);\n  setView(RT.view || 'dashboard');\n}\n\nasync function loadProviders() {\n  const j = await api('/providers');\n  STATE.providers = j.providers || [];\n}\nasync function loadKeys() {\n  const j = await api('/keys');\n  STATE.keys = j.keys || [];\n}\nasync function loadSettings() {\n  const j = await api('/settings');\n  STATE.settings = j.settings || {};\n  STATE.passMode = j.passMode || 'stored';\n}\n\n/* ---------- chrome ---------- */\nfunction statusDotCls(st) { return st === 'valid' ? 'ok' : st === 'invalid' ? 'bad' : st === 'warn' ? 'warn' : 'idle'; }\n\nfunction computeNotifs() {\n  const out = [];\n  const USAGE_WARN = 80, USAGE_CRIT = 95;\n  for (const k of STATE.keys) {\n    const parts = [];\n    if (k.quotaUsd > 0) {\n      const p = Math.min(100, Math.round(k.usedUsd / k.quotaUsd * 100));\n      if (p >= 100) parts.push({ level: 'bad', msg: t('notif.quotaDone', { label: k.name }) });\n      else if (p >= USAGE_CRIT) parts.push({ level: 'bad', msg: t('notif.quotaCritical', { label: k.name, p }) });\n      else if (p >= USAGE_WARN) parts.push({ level: 'warn', msg: t('notif.quotaWarn', { label: k.name, p }) });\n    }\n    if (k.quotaTokens > 0) {\n      const p = Math.min(100, Math.round(k.usedTokens / k.quotaTokens * 100));\n      if (p >= 100) parts.push({ level: 'bad', msg: t('notif.quotaDone', { label: k.name }) });\n      else if (p >= USAGE_CRIT) parts.push({ level: 'bad', msg: t('notif.quotaCritical', { label: k.name, p }) });\n      else if (p >= USAGE_WARN) parts.push({ level: 'warn', msg: t('notif.quotaWarn', { label: k.name, p }) });\n    }\n    if (k.expiresAt) {\n      const days = Math.ceil((new Date(k.expiresAt + (String(k.expiresAt).length === 10 ? 'T23:59:59' : '')).getTime() - Date.now()) / 86400000);\n      if (days < 0) parts.push({ level: 'bad', msg: t('notif.expired', { label: k.name }) });\n      else if (days <= 3) parts.push({ level: 'bad', msg: t('notif.expiryWarn', { label: k.name, d: days }) });\n      else if (days <= 14) parts.push({ level: 'warn', msg: t('notif.expiryWarn', { label: k.name, d: days }) });\n    }\n    for (const p of parts) out.push({ ...p, go: 'keys' });\n  }\n  for (const p of STATE.providers) {\n    if (p.status === 'invalid') out.push({ level: 'bad', msg: t('notif.invalidChannel', { name: p.name }), go: 'providers' });\n  }\n  return out;\n}\n\nfunction renderChrome() {\n  /* brand */\n  $('#brandLogo').innerHTML = icon('logo');\n  $('#brandName').textContent = (STATE.site.name || 'API Router').toUpperCase();\n  $('#brandVer').textContent = 'v' + APP_VERSION;\n  $('#stVer').textContent = APP_VERSION;\n  /* sidebar stats */\n  const nValid = STATE.providers.filter(p => p.status === 'valid' || p.status === 'warn').length;\n  const nInvalid = STATE.providers.filter(p => p.status === 'invalid').length;\n  const nKeysActive = STATE.keys.filter(k => k.enabled).length;\n  $('#sideStats').innerHTML = `\n    <div class=\"ss-row\"><span class=\"ss-dot\" style=\"background:var(--ok)\"></span>${esc(t('st.valid'))}<span class=\"ss-num\">${nValid}</span></div>\n    <div class=\"ss-row\"><span class=\"ss-dot\" style=\"background:var(--bad)\"></span>${esc(t('st.invalid'))}<span class=\"ss-num\">${nInvalid}</span></div>\n    <div class=\"ss-row\"><span class=\"ss-dot\" style=\"background:var(--idle)\"></span>${esc(t('nav.keys'))}<span class=\"ss-num\">${nKeysActive}</span></div>`;\n  /* statusbar */\n  $('#stMode').innerHTML = esc(t('status.connected'));\n  $('#stCounts').textContent = `${STATE.providers.length} ${t('common.provider')} · ${STATE.keys.length} ${t('common.key')}`;\n  $('#stDot').style.background = 'var(--ok)';\n  /* buttons */\n  const themeBtn = $('#btnTheme');\n  themeBtn.innerHTML = icon(document.documentElement.dataset.theme === 'dark' ? 'sun' : 'moon');\n  const langBtn = $('#btnLang');\n  langBtn.innerHTML = icon('globe');\n  $('#btnLogout').innerHTML = icon('off');\n  $('#btnSidebar').innerHTML = icon('panel');\n  $('#btnPalette').innerHTML = icon('command');\n  const bellBtn = $('#btnBell');\n  const n = computeNotifs().length;\n  bellBtn.innerHTML = icon('bell') + `<span class=\"bell-badge\" id=\"bellBadge\" ${n ? '' : 'hidden'}>${n > 9 ? '9+' : n}</span>`;\n  /* nav active */\n  $$('#nav .nav-item').forEach(b => b.classList.toggle('active', b.dataset.view === RT.view));\n  /* localized labels */\n  localizeStatic();\n  applySidebar();\n}\nfunction localizeStatic() {\n  $$('[data-t]').forEach(el => { el.textContent = t(el.dataset.t); });\n  $$('[data-t-ph]').forEach(el => { el.placeholder = t(el.dataset.tPh); });\n  $$('[data-icon]').forEach(el => { if (!el.querySelector('svg')) el.innerHTML = icon(el.dataset.icon); });\n}\n\n/* bell dropdown */\nfunction renderBellMenu(anchor) {\n  $$('.ctxmenu').forEach(m => m.remove());\n  const notifs = computeNotifs();\n  const menu = document.createElement('div');\n  menu.className = 'ctxmenu';\n  menu.style.cssText = 'min-width:300px;max-width:min(90vw,360px);max-height:50vh;overflow-y:auto';\n  menu.innerHTML = notifs.length\n    ? notifs.map(n => `\n      <div class=\"ctx-item ${n.level === 'bad' ? 'danger' : ''}\" data-go=\"${n.go}\">\n        ${icon(n.level === 'bad' ? 'alert' : 'gauge', 14)}\n        <span style=\"white-space:normal;line-height:1.6\">${esc(n.msg)}</span>\n      </div>`).join('')\n    : `<div style=\"padding:16px;text-align:center;color:var(--text3);font-size:.8rem\">${esc(t('notif.empty'))}</div>`;\n  document.body.appendChild(menu);\n  const r = anchor.getBoundingClientRect();\n  const top = Math.min(r.bottom + 8, innerHeight - 12 - menu.offsetHeight);\n  menu.style.top = top + 'px';\n  menu.style[inland()] = Math.max(8, r[inland()] - 120) + 'px';\n  menu.querySelectorAll('[data-go]').forEach(item => item.onclick = () => { closeMenus(); setView(item.dataset.go); });\n  setTimeout(() => document.addEventListener('pointerdown', onDocMenu), 10);\n}\nfunction inland() { return document.documentElement.dir === 'rtl' ? 'right' : 'left'; }\nfunction onDocMenu(e) { if (!e.target.closest('.ctxmenu')) { closeMenus(); } }\nfunction closeMenus() {\n  $$('.ctxmenu').forEach(m => m.remove());\n  document.removeEventListener('pointerdown', onDocMenu);\n}\n\n/* add button menu */\nfunction renderAddMenu(anchor) {\n  $$('.ctxmenu').forEach(m => m.remove());\n  const menu = document.createElement('div');\n  menu.className = 'ctxmenu';\n  const items = [\n    { ic: 'layers', label: t('prov.new'), act: () => openProviderModal() },\n    { ic: 'keys', label: t('keys.new'), act: () => openKeyModal() },\n    { ic: 'zap', label: t('actions.testAll'), act: () => testAllProviders() },\n    { ic: 'download', label: t('set.export'), act: () => exportBackup() },\n  ];\n  menu.innerHTML = items.map((it, i) => `<button class=\"ctx-item\" data-i=\"${i}\">${icon(it.ic,14)} ${esc(it.label)}</button>`).join('');\n  document.body.appendChild(menu);\n  const r = anchor.getBoundingClientRect();\n  menu.style.top = (r.bottom + 8) + 'px';\n  menu.style[inland()] = r[inland()] + 'px';\n  menu.querySelectorAll('[data-i]').forEach(b => b.onclick = () => { closeMenus(); items[+b.dataset.i].act(); });\n  setTimeout(() => document.addEventListener('pointerdown', onDocMenu), 10);\n}\n\nfunction applySidebar() {\n  const rail = UI_PREFS.sidebar === 'rail';\n  $('#appRoot').classList.toggle('rail', rail);\n}\nfunction toggleSidebar() {\n  UI_PREFS.sidebar = UI_PREFS.sidebar === 'rail' ? 'full' : 'rail';\n  savePrefs(); applySidebar();\n}\n\n/* ---------- views ---------- */\nconst VIEWS = ['dashboard','providers','models','keys','logs','usage','docs','workersai','settings'];\nfunction setView(v) {\n  if (!VIEWS.includes(v)) v = 'dashboard';\n  RT.view = v;\n  location.hash = '#/' + v;\n  renderChrome();\n  const main = $('#main');\n  main.scrollTop = 0;\n  const fn = {\n    dashboard: renderDashboard, providers: renderProviders, models: renderModels,\n    keys: renderKeys, logs: renderLogs, usage: renderUsage, docs: renderDocs, workersai: renderWorkersAI, settings: renderSettings,\n  }[v];\n  fn(main);\n}\nfunction viewHead(iconName, titleKey, subKey, extra) {\n  return `<div class=\"view-head\">\n    <div><div class=\"view-title\">${icon(iconName, 20)} ${esc(t(titleKey))}</div><div class=\"view-sub\">${esc(t(subKey))}</div></div>\n    ${extra || ''}\n  </div>`;\n}\nfunction emptyState(iconName, title, sub, actionsHtml) {\n  return `<div class=\"empty-state\">\n    <div class=\"es-art\">${icon(iconName, 44)}</div>\n    <h2>${esc(title)}</h2>\n    <p>${esc(sub)}</p>\n    <div class=\"es-acts\">${actionsHtml || ''}</div>\n  </div>`;\n}\n\n/* ============ charts (canvas, letterpress style) ============ */\nfunction chartColors() {\n  const st = getComputedStyle(document.documentElement);\n  return {\n    ink: st.getPropertyValue('--ink').trim(),\n    faint: st.getPropertyValue('--ink-faint').trim(),\n    accent: st.getPropertyValue('--accent').trim(),\n    ok: st.getPropertyValue('--ok').trim(),\n    bad: st.getPropertyValue('--bad').trim(),\n    warn: st.getPropertyValue('--warn').trim(),\n  };\n}\nfunction toEnDigits(s) { return String(s).replace(/[۰-۹]/g, d => '۰۱۲۳۴۵۶۷۸۹'.indexOf(d)).replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d)); }\nfunction drawBars(canvas, labels, series, opts) {\n  opts = opts || {};\n  const dpr = Math.min(2, window.devicePixelRatio || 1);\n  const w = canvas.clientWidth || 600, h = canvas.clientHeight || 200;\n  canvas.width = w * dpr; canvas.height = h * dpr;\n  const c = canvas.getContext('2d');\n  c.scale(dpr, dpr);\n  c.clearRect(0, 0, w, h);\n  const col = chartColors();\n  const padL = 38, padR = 8, padT = 10, padB = 22;\n  const cw = w - padL - padR, chh = h - padT - padB;\n  const maxVal = Math.max(1, ...series.flatMap(s => s.values));\n  const steps = 4;\n  /* grid */\n  c.strokeStyle = col.ink; c.globalAlpha = .18; c.lineWidth = 1;\n  c.setLineDash([3, 4]);\n  for (let i = 0; i <= steps; i++) {\n    const y = padT + chh - (chh * i / steps);\n    c.beginPath(); c.moveTo(padL, y); c.lineTo(w - padR, y); c.stroke();\n  }\n  c.setLineDash([]);\n  /* y labels (mono) */\n  c.globalAlpha = .8; c.fillStyle = col.faint;\n  c.font = '9px \"JetBrains Mono\",monospace';\n  c.textAlign = 'left';\n  for (let i = 0; i <= steps; i++) {\n    const v = maxVal * i / steps;\n    const y = padT + chh - (chh * i / steps);\n    const label = v >= 1e6 ? (v / 1e6).toFixed(1).replace(/\\.0$/, '') + 'M' : v >= 1e3 ? (v / 1e3).toFixed(1).replace(/\\.0$/, '') + 'k' : toEnDigits(fmtNum(Math.round(v)));\n    c.fillText(String(label), 2, y + 3);\n  }\n  /* x labels */\n  const showEvery = Math.ceil(labels.length / Math.max(4, Math.floor(cw / 46)));\n  c.textAlign = 'center';\n  labels.forEach((lb, i) => {\n    if (i % showEvery !== 0 && i !== labels.length - 1) return;\n    const x = padL + cw * ((i + .5) / labels.length);\n    c.fillText(toEnDigits(String(lb)), x, h - 6);\n  });\n  c.globalAlpha = 1;\n  /* bars */\n  const n = series.length;\n  const slot = cw / Math.max(1, labels.length);\n  const barW = Math.min(30, Math.max(2, (slot * .72) / n));\n  labels.forEach((_, i) => {\n    series.forEach((s, si) => {\n      const v = s.values[i] || 0;\n      if (!v) return;\n      const bh = Math.max(1, chh * (v / maxVal));\n      const x0 = padL + cw * ((i + .5) / labels.length) - (barW * n) / 2 + si * barW;\n      const y0 = padT + chh - bh;\n      c.fillStyle = s.color || col.accent;\n      c.strokeStyle = col.ink; c.lineWidth = 1;\n      c.beginPath();\n      c.rect(x0 + .5, y0 + .5, barW - 1, bh - .5);\n      c.fill(); c.globalAlpha = .55; c.stroke(); c.globalAlpha = 1;\n    });\n  });\n  /* baseline */\n  c.strokeStyle = col.ink; c.globalAlpha = .6; c.lineWidth = 1.5;\n  c.beginPath(); c.moveTo(padL, padT + chh); c.lineTo(w - padR, padT + chh); c.stroke();\n  c.globalAlpha = 1;\n}\n\n/* ============ dashboard ============ */\nasync function renderDashboard(main) {\n  main.innerHTML = `<div class=\"view\">${viewHead('dashboard', 'nav.dashboard', 'dash.sub')}${esc(t('common.loading'))}</div>`;\n  let j;\n  try { j = await api('/stats?days=' + RT.range); } catch { return; }\n  STATE.stats = j;\n  const s = j;\n  const greet = t('dash.hello');\n  const dateStr = new Intl.DateTimeFormat(LOCALE(), { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' }).format(new Date());\n  const empty = s.counts.providers === 0;\n\n  main.innerHTML = `\n  <div class=\"view\">\n    ${viewHead('dashboard', 'nav.dashboard', 'dash.sub', `\n      <div class=\"dash-range\">\n        ${[7,14,30].map(d => `<button class=\"${RT.range === d ? 'on' : ''}\" data-range=\"${d}\">${t('dash.days' + d)}</button>`).join('')}\n      </div>`)}\n    <div class=\"dash-hero\">\n      <div>\n        <div class=\"dash-greet\">${esc(greet)}</div>\n        <div class=\"dash-date\">${esc(dateStr)}</div>\n      </div>\n      <div style=\"margin-inline-start:auto\" class=\"chipbar\">\n        <span class=\"badge ${s.counts.healthyChannels === s.counts.providers && s.counts.providers > 0 ? 'ok' : 'warn'}\">\n          ${icon('shield', 11)} ${esc(t('dash.channelHealth', { ok: s.counts.healthyChannels, total: s.counts.providers }))}\n        </span>\n      </div>\n    </div>\n\n    ${empty ? emptyState('layers', t('dash.empty.title'), t('dash.empty.sub'),\n      `<button class=\"btn primary\" id=\"dashEmptyAdd\">${icon('plus',15)} ${esc(t('dash.empty.start'))}</button>`) : ''}\n\n    <div class=\"stat-grid\">\n      <div class=\"stat-card\"><div class=\"sc-ic\">${icon('zap',16)}</div><div class=\"sc-val\">${fmtNum(s.today.requests)}</div><div class=\"sc-label\">${esc(t('dash.today'))}</div></div>\n      <div class=\"stat-card\"><div class=\"sc-ic\">${icon('model',16)}</div><div class=\"sc-val\">${fmtNum(s.today.tokens)}</div><div class=\"sc-label\">${esc(t('dash.todayTokens'))}</div></div>\n      <div class=\"stat-card\"><div class=\"sc-ic\">${icon('wallet',16)}</div><div class=\"sc-val\">$${fmtCost(s.today.cost)}</div><div class=\"sc-label\">${esc(t('dash.todayCost'))}</div></div>\n      <div class=\"stat-card\"><div class=\"sc-ic\">${icon('gauge',16)}</div><div class=\"sc-val\">${fmtNum(s.totals.avgLatency)}<small style=\"font-size:.6em\">ms</small></div><div class=\"sc-label\">${esc(t('dash.avgLatency'))}</div></div>\n      <div class=\"stat-card\"><div class=\"sc-ic\">${icon('activity',16)}</div><div class=\"sc-val\">${fmtNum(s.totals.requests)}</div><div class=\"sc-label\">${esc(t('dash.requests'))}</div></div>\n      <div class=\"stat-card\"><div class=\"sc-ic\">${icon('keys',16)}</div><div class=\"sc-val\">${fmtNum(s.counts.activeKeys)}</div><div class=\"sc-label\">${esc(t('nav.keys'))}</div></div>\n    </div>\n\n    <div class=\"dash-grid\">\n      <div class=\"dash-col\">\n        <div class=\"panel\">\n          <div class=\"panel-head\">${icon('chart',16)} ${esc(t('dash.byDay'))}\n            <div class=\"seg\" style=\"margin-inline-start:auto\" id=\"dashMetric\">\n              <button data-m=\"requests\" class=\"on\">${esc(t('common.requests'))}</button>\n              <button data-m=\"tokens\">${esc(t('common.tokens'))}</button>\n              <button data-m=\"cost\">${esc(t('common.cost'))}</button>\n            </div>\n          </div>\n          <div class=\"panel-body\" style=\"padding-bottom:8px\">\n            <div class=\"chart-frame\"><canvas id=\"dashChart\"></canvas></div>\n            <div class=\"chart-legend\">\n              <span class=\"cl\"><span class=\"ss-dot\" style=\"background:var(--accent)\"></span><span id=\"dashLegend1\"></span></span>\n              <span class=\"cl\"><span class=\"ss-dot\" style=\"background:var(--bad)\"></span>${esc(t('dash.errors'))}</span>\n            </div>\n          </div>\n        </div>\n        <div class=\"panel\">\n          <div class=\"panel-head\">${icon('list',16)} ${esc(t('dash.recent'))}\n            <button class=\"btn sm\" id=\"dashAllLogs\" style=\"margin-inline-start:auto\">${icon('external',13)} ${esc(t('nav.logs'))}</button>\n          </div>\n          <div class=\"panel-body\" style=\"padding:0\">\n            ${recentLogsTable(s.recent)}\n          </div>\n        </div>\n      </div>\n      <div class=\"dash-col\">\n        <div class=\"panel\">\n          <div class=\"panel-head\">${icon('sparkle',16)} ${esc(t('dash.quick'))}</div>\n          <div class=\"quick-grid\" style=\"padding:14px 16px\">\n            <button class=\"quick-btn\" data-quick=\"prov\">${icon('layers',21)}${esc(t('dash.q.addProvider'))}</button>\n            <button class=\"quick-btn\" data-quick=\"key\">${icon('keys',21)}${esc(t('dash.q.addKey'))}</button>\n            <button class=\"quick-btn\" data-quick=\"test\">${icon('zap',21)}${esc(t('dash.q.testAll'))}</button>\n            <button class=\"quick-btn\" data-quick=\"backup\">${icon('download',21)}${esc(t('dash.q.export'))}</button>\n          </div>\n        </div>\n        <div class=\"panel\">\n          <div class=\"panel-head\">${icon('model',16)} ${esc(t('dash.byModel'))}</div>\n          <div class=\"panel-body\" style=\"padding:0\">${topTable(s.byModel, x => x.model, x => fmtNum(x.requests), x => '$' + fmtCost(x.cost))}</div>\n        </div>\n        <div class=\"panel\">\n          <div class=\"panel-head\">${icon('layers',16)} ${esc(t('dash.byProvider'))}</div>\n          <div class=\"panel-body\" style=\"padding:0\">${topTable(s.byProvider, x => x.name, x => fmtNum(x.requests), x => '$' + fmtCost(x.cost))}</div>\n        </div>\n        <div class=\"panel\">\n          <div class=\"panel-head\">${icon('keys',16)} ${esc(t('dash.byKey'))}</div>\n          <div class=\"panel-body\" style=\"padding:0\">${topTable(s.byKey, x => x.name, x => fmtNum(x.requests), x => '$' + fmtCost(x.cost))}</div>\n        </div>\n      </div>\n    </div>\n  </div>`;\n\n  /* interactions */\n  main.querySelectorAll('[data-range]').forEach(b => b.onclick = () => { RT.range = +b.dataset.range; renderDashboard(main); });\n  const dq = main.querySelector('#dashEmptyAdd'); if (dq) dq.onclick = () => openProviderModal();\n  main.querySelector('#dashAllLogs').onclick = () => setView('logs');\n  main.querySelectorAll('[data-quick]').forEach(b => b.onclick = () => {\n    const q = b.dataset.quick;\n    if (q === 'prov') openProviderModal();\n    else if (q === 'key') openKeyModal();\n    else if (q === 'test') testAllProviders();\n    else if (q === 'backup') exportBackup();\n  });\n  let metric = 'requests';\n  const drawDash = () => {\n    const byDay = s.byDay || [];\n    const labels = byDay.map(d => dayLabel(d.day));\n    const vals = byDay.map(d => metric === 'requests' ? d.requests : metric === 'tokens' ? (d.tin + d.tout) : d.cost);\n    const errs = byDay.map(d => d.errors || 0);\n    const legend1 = main.querySelector('#dashLegend1');\n    if (legend1) legend1.textContent = t(metric === 'requests' ? 'common.requests' : metric === 'tokens' ? 'common.tokens' : 'common.cost');\n    const cv = main.querySelector('#dashChart');\n    const cc = chartColors();\n    if (cv) drawBars(cv, labels, [\n      { values: vals, color: cc.accent },\n      ...(errs.some(e => e > 0) && metric === 'requests' ? [{ values: errs, color: cc.bad }] : []),\n    ]);\n  };\n  main.querySelectorAll('#dashMetric button').forEach(b => b.onclick = () => {\n    main.querySelectorAll('#dashMetric button').forEach(x => x.classList.remove('on'));\n    b.classList.add('on'); metric = b.dataset.m; drawDash();\n  });\n  drawDash();\n}\n\nfunction recentLogsTable(rows) {\n  if (!rows || !rows.length) return `<div style=\"padding:18px;color:var(--text3);text-align:center;font-size:.82rem\">${esc(t('logs.empty'))}</div>`;\n  return `<div class=\"table-wrap\"><table class=\"tbl\">\n    <thead><tr><th>${esc(t('common.time'))}</th><th>${esc(t('common.key'))}</th><th>${esc(t('common.model'))}</th><th>${esc(t('logs.in'))}/${esc(t('logs.out'))}</th><th>${esc(t('common.cost'))}</th><th>${esc(t('common.status'))}</th></tr></thead>\n    <tbody>${rows.map(r => `<tr>\n      <td class=\"td-mono\">${esc(fmtDateTime(r.ts))}</td>\n      <td class=\"td-strong\">${esc(r.key_name || '—')}</td>\n      <td class=\"td-mono\">${esc(r.model)}${smartBadge(r.smart_route)}</td>\n      <td class=\"num\">${fmtNum(r.input_tokens)} / ${fmtNum(r.output_tokens)}</td>\n      <td class=\"num\">$${fmtCost(r.cost)}</td>\n      <td>${r.ok ? `<span class=\"badge ok\">${r.status_code || 200}</span>` : `<span class=\"badge bad\">${r.status_code || 'ERR'}</span>`}</td>\n    </tr>`).join('')}</tbody>\n  </table></div>`;\n}\nfunction topTable(rows, nameFn, valFn, rightFn) {\n  if (!rows || !rows.length) return `<div style=\"padding:16px;color:var(--text3);text-align:center;font-size:.8rem\">${esc(t('usage.noData'))}</div>`;\n  const max = Math.max(...rows.map(r => valFn(r).replace(/[^\\d]/g, '') || 0), 1);\n  return `<div style=\"padding:6px 16px 14px\">${rows.slice(0, 8).map(r => `\n    <div class=\"act-row\" style=\"display:flex;align-items:center;gap:10px;padding:8px 0;border-bottom:1px dotted var(--ink);font-size:.8rem\">\n      <span style=\"overflow:hidden;text-overflow:ellipsis;white-space:nowrap\" class=\"td-strong\">${esc(String(nameFn(r)))}</span>\n      <div class=\"usage-bar ok\" style=\"flex:1;min-width:40px\"><i style=\"width:${Math.max(4, Math.round((parseInt(valFn(r).replace(/[^\\d]/g,''))||0)/max*100))}%\"></i></div>\n      <span class=\"num\" style=\"font-size:.72rem\">${esc(valFn(r))}</span>\n      <span class=\"num\" style=\"font-size:.7rem;color:var(--text3)\">${esc(rightFn(r))}</span>\n    </div>`).join('')}</div>`;\n}\n\n/* ---------- continue in admin2.js (same scope) ---------- */\n\n\n/* ============ API Router admin — views, modals, palette, init (part 2) ============ */\n\n/* ==================== PROVIDERS ==================== */\nasync function renderProviders(main) {\n  main.innerHTML = `<div class=\"view\">${viewHead('layers', 'nav.providers', 'prov.sub')}${esc(t('common.loading'))}</div>`;\n  try { await loadProviders(); } catch { return; }\n  renderProvidersInner(main);\n}\nfunction renderProvidersInner(main) {\n  const collapsed = new Set(UI_PREFS.collapsed || []);\n  const provs = STATE.providers;\n  main.innerHTML = `\n  <div class=\"view\">\n    ${viewHead('layers', 'nav.providers', 'prov.sub', `\n      <div class=\"top-actions\">\n        <button class=\"btn\" id=\"provTestAll\">${icon('zap',15)} ${esc(t('actions.testAll'))}</button>\n        <button class=\"btn primary\" id=\"provAdd\">${icon('plus',15)} ${esc(t('prov.new'))}</button>\n      </div>`)}\n    <div class=\"keys-toolbar\">\n      <div class=\"chipbar\" id=\"provFilter\">\n        <button class=\"chip on\" data-f=\"all\">${esc(t('common.all'))} <span class=\"c-n\">${provs.length}</span></button>\n        <button class=\"chip\" data-f=\"valid\">${esc(t('st.valid'))} <span class=\"c-n\">${provs.filter(p => p.status === 'valid').length}</span></button>\n        <button class=\"chip\" data-f=\"invalid\">${esc(t('st.invalid'))} <span class=\"c-n\">${provs.filter(p => p.status === 'invalid').length}</span></button>\n        <button class=\"chip\" data-f=\"unknown\">${esc(t('st.unknown'))} <span class=\"c-n\">${provs.filter(p => p.status === 'unknown' || p.status === 'warn' || p.status === 'error').length}</span></button>\n      </div>\n      <div class=\"spacer\"></div>\n      <button class=\"btn sm\" id=\"provExpandAll\">${icon('chevron',13)} ${esc(t('keys.collapseAll'))}</button>\n    </div>\n    <div id=\"provList\">\n      ${provs.length ? provs.map((p, i) => providerSection(p, !collapsed.has(p.id), i)).join('')\n        : `<div class=\"empty-keys\" id=\"provEmpty\">${icon('plus',22)}<span>${esc(t('dash.empty.start'))}</span></div>`}\n    </div>\n  </div>`;\n  let filter = 'all';\n  const applyFilter = () => {\n    main.querySelectorAll('.provider').forEach(el => {\n      const p = provs.find(x => x.id === el.dataset.id);\n      el.style.display = !p || filter === 'all' || p.status === filter ||\n        (filter === 'unknown' && ['unknown','warn','error'].includes(p.status)) ? '' : 'none';\n    });\n  };\n  main.querySelectorAll('#provFilter .chip').forEach(c => c.onclick = () => {\n    main.querySelectorAll('#provFilter .chip').forEach(x => x.classList.remove('on'));\n    c.classList.add('on'); filter = c.dataset.f; applyFilter();\n  });\n  const addBtn = main.querySelector('#provAdd');\n  addBtn.onclick = () => openProviderModal();\n  const emptyEl = main.querySelector('#provEmpty');\n  if (emptyEl) emptyEl.onclick = () => openProviderModal();\n  main.querySelector('#provTestAll').onclick = () => testAllProviders();\n  main.querySelector('#provExpandAll').onclick = () => {\n    const collapse = ![...main.querySelectorAll('.provider')].every(el => el.classList.contains('collapsed'));\n    UI_PREFS.collapsed = collapse ? provs.map(p => p.id) : [];\n    savePrefs(); renderProvidersInner(main);\n  };\n  /* per-provider actions */\n  main.querySelectorAll('.provider').forEach(el => {\n    const id = el.dataset.id;\n    el.querySelector('.prov-head').onclick = e => {\n      if (e.target.closest('button')) return;\n      el.classList.toggle('collapsed');\n      const set = new Set(UI_PREFS.collapsed || []);\n      if (el.classList.contains('collapsed')) set.add(id); else set.delete(id);\n      UI_PREFS.collapsed = [...set]; savePrefs();\n    };\n    el.querySelectorAll('[data-act]').forEach(b => {\n      b.onclick = async () => {\n        const act = b.dataset.act;\n        if (act === 'edit') openProviderModal(provs.find(p => p.id === id));\n        else if (act === 'test') await testProvider(id, b);\n        else if (act === 'testkeys') await testProviderKeys(id, b);\n        else if (act === 'del') {\n          const p = provs.find(x => x.id === id);\n          if (await confirmDialog({ text: esc(t('prov.confirmDel', { name: p.name })) })) {\n            try { await api('/providers/' + id, 'DELETE'); toastDone(t('prov.deleted')); renderProvidersInner(main); renderChrome(); } catch { toastErr(); }\n          }\n        }\n      };\n    });\n  });\n  applyFilter();\n}\nfunction providerSection(p, open, idx) {\n  const activeKeys = (p.keys || []).filter(k => k.enabled !== false);\n  const dotCls = statusDotCls(p.status);\n  return `\n  <div class=\"provider ${open ? '' : 'collapsed'}\" data-id=\"${p.id}\" style=\"animation-delay:${Math.min(idx * 40, 320)}ms\">\n    <div class=\"prov-head\">\n      <span class=\"prov-chev\">${icon('chevron',16)}</span>\n      <span class=\"provider-mark\" style=\"color:${(PRESETS[p.preset] || PRESETS.custom).color}\">${mark(p.preset, 23)}</span>\n      <div class=\"prov-info\">\n        <div class=\"prov-line\">\n          <span class=\"status-dot ${dotCls}\" title=\"${esc(t('prov.' + (p.status === 'warn' ? 'testWarn' : p.status === 'valid' ? 'testOk' : p.status === 'invalid' ? 'testBad' : 'untested')))}\"></span>\n          <span class=\"provider-name\">${esc(p.name)}</span>\n          ${p.enabled ? '' : `<span class=\"badge idle\">${esc(t('common.disabled'))}</span>`}\n          <span class=\"pm-badge\">${icon('key2',10)} ${esc(t('prov.keyCount', { n: activeKeys.length }))}</span>\n          <span class=\"pm-badge\">${icon('model',10)} ${esc(t('prov.modelCount', { n: (p.models || []).length }))}</span>\n          ${p.latencyMs ? `<span class=\"pm-badge\">${icon('zap',10)} ${p.latencyMs}ms</span>` : ''}\n        </div>\n        <div class=\"prov-line\"><span class=\"provider-url\">${icon('globe',11)}<span class=\"pu-txt\">${esc(p.baseUrl)}</span></span></div>\n      </div>\n      <div class=\"prov-acts\">\n        <button class=\"kr-btn\" data-act=\"test\" title=\"${esc(t('prov.test'))}\">${icon('zap',13)}</button>\n        <button class=\"kr-btn\" data-act=\"testkeys\" title=\"${esc(t('prov.testKeys'))}\">${icon('shield',13)}</button>\n        <button class=\"kr-btn\" data-act=\"edit\" title=\"${esc(t('actions.edit'))}\">${icon('pencil',13)}</button>\n        <button class=\"kr-btn danger\" data-act=\"del\" title=\"${esc(t('actions.delete'))}\">${icon('trash',13)}</button>\n      </div>\n    </div>\n    <div class=\"keys-wrap\"><div class=\"keys-inner\">\n      ${activeKeys.map(k => `\n        <div class=\"keyrow\">\n          <div class=\"kr-main\">\n            <span class=\"status-dot ${statusDotCls(k.status)}\"></span>\n            <span class=\"kr-label\">${esc(k.label || (PRESETS[p.preset] || {}).name || 'Key')}</span>\n            <span class=\"kr-secret\">${esc(k.value.slice(0, 6) + '••••••••' + k.value.slice(-4))}</span>\n            ${k.status === 'invalid' ? `<span class=\"badge bad\">${esc(t('st.invalid'))}</span>` : ''}\n            ${k.lastLatency ? `<span class=\"kr-lat\">${icon('zap',10)} ${k.lastLatency}ms</span>` : ''}\n          </div>\n        </div>`).join('') || `<div style=\"padding:10px;color:var(--text3);font-size:.78rem\">${esc(t('prov.noKeys'))}</div>`}\n      ${(p.notes || '') ? `<div class=\"kr-note\">${icon('info',12)} ${esc(p.notes)}</div>` : ''}\n      ${Object.keys(p.modelMapping || {}).length ? `\n        <div class=\"kr-note\">${icon('exchange',12)} ${esc(t('prov.mapping'))}: <span class=\"mono ltr\">${esc(Object.entries(p.modelMapping).map(([a, b]) => a + '→' + b).join(' · ')).slice(0, 300)}</span></div>` : ''}\n    </div></div>\n  </div>`;\n}\n\nasync function testProvider(id, btn) {\n  const p = STATE.providers.find(x => x.id === id);\n  if (!p) return null;\n  if (btn) btn.classList.add('testing');\n  try {\n    const j = await api('/providers/' + id + '/test', 'POST', { saveModels: false });\n    const r = j.result;\n    if (r.status === 'valid') toastDone(t('prov.testOk', { ms: r.latency }));\n    else if (r.status === 'invalid') toast(t('prov.testBad') + (r.error ? ' — ' + r.error : ''), { type: 'bad', icon: 'x' });\n    else if (r.status === 'warn') toast(t('prov.testWarn') + (r.error ? ' — ' + r.error : ''), { type: 'info', icon: 'alert' });\n    else toast(t('prov.testErr') + (r.error ? ' — ' + r.error : ''), { type: 'bad', icon: 'alert' });\n    await loadProviders();\n    renderProvidersInner($('#main'));\n    renderChrome();\n    return r;\n  } catch { toastErr(); return null; }\n  finally { if (btn) btn.classList.remove('testing'); }\n}\n/* per-key health test (\"تست گیرنده فعال بودن کلید\") */\nasync function testProviderKeys(id, btn) {\n  const p = STATE.providers.find(x => x.id === id);\n  if (!p) return null;\n  if (btn) btn.classList.add('testing');\n  try {\n    const j = await api('/providers/' + id + '/test-keys', 'POST', {});\n    const res = j.keyResults || [];\n    const okN = res.filter(k => k.status === 'valid').length;\n    const badN = res.filter(k => k.status === 'invalid' || k.status === 'error').length;\n    if (badN === 0) toastDone(t('prov.testKeysOk', { ok: okN }));\n    else toast(t('prov.testKeysDone', { ok: okN, bad: badN }), { type: badN && !okN ? 'bad' : 'info', icon: badN && !okN ? 'alert' : 'check' });\n    await loadProviders();\n    if (RT.view === 'providers') renderProvidersInner($('#main'));\n    renderChrome();\n    return j;\n  } catch { toastErr(); return null; }\n  finally { if (btn) btn.classList.remove('testing'); }\n}\nasync function testAllProviders() {\n  const n = STATE.providers.length;\n  if (!n) { toastErr(t('dash.empty.sub')); return; }\n  const el = toast(t('prov.testAllRun', { n }), { type: 'info', icon: 'zap', timeout: 0 });\n  try {\n    const j = await api('/providers/test-all', 'POST', {});\n    let ok = 0, bad = 0, okKeys = 0, badKeys = 0;\n    for (const r of j.results || []) {\n      if (r.status === 'disabled') continue;\n      if (r.status === 'valid' || r.status === 'warn') ok++; else bad++;\n      for (const k of (r.keyResults || [])) { if (k.status === 'valid') okKeys++; else badKeys++; }\n    }\n    el.remove();\n    toast(t('prov.testAllDone', { ok, bad }) + ' — ' + t('prov.testAllKeys', { ok: okKeys, bad: badKeys }), { type: badKeys && !okKeys ? 'bad' : 'ok', icon: badKeys && !okKeys ? 'alert' : 'check', timeout: 4600 });\n    await loadProviders();\n    if (RT.view === 'providers') renderProvidersInner($('#main')); else setView(RT.view);\n    renderChrome();\n  } catch { el.remove(); toastErr(); }\n}\n\n/* ---------- provider modal ---------- */\nfunction openProviderModal(p) {\n  const isNew = !p;\n  const preset = p ? p.preset : 'openai';\n  const mappingStr = p ? JSON.stringify(p.modelMapping || {}, null, 1) : '';\n  const html = `\n    <div class=\"modal-head\">\n      <span class=\"mh-ic\">${icon('layers',18)}</span>\n      <div><div class=\"modal-title\">${esc(isNew ? t('prov.new') : t('prov.edit'))}</div><div class=\"modal-sub\">${esc(t('prov.sub') || '')}</div></div>\n      <button class=\"icon-btn modal-x\">${icon('x',14)}</button>\n    </div>\n    <div class=\"modal-body\">\n      <div class=\"preset-grid\" id=\"presetGrid\" style=\"max-height:190px;overflow-y:auto\">\n        ${Object.entries(PRESETS).map(([id, pr]) => `\n          <button class=\"preset-tile ${id === preset ? 'on' : ''}\" data-preset=\"${id}\" title=\"${pr.docs}\" style=\"${id === preset ? '' : ''}\">\n            <span style=\"color:${pr.color};display:grid;place-items:center\">${mark(id,19)}</span>${esc(pr.name)}\n          </button>`).join('')}\n      </div>\n      <div class=\"form-group\">\n        <label class=\"field-label\">${icon('globe',13)} ${esc(t('prov.preset'))}</label>\n        <select class=\"input\" id=\"pmType\">\n          <option value=\"openai\" ${(p ? p.type : 'openai') === 'openai' ? 'selected' : ''}>OpenAI-compatible (OpenAI, Groq, DeepSeek, OpenRouter, …)</option>\n          <option value=\"anthropic\" ${(p && p.type) === 'anthropic' ? 'selected' : ''}>Anthropic Messages</option>\n          <option value=\"gemini\" ${(p && p.type) === 'gemini' ? 'selected' : ''}>Google Gemini native</option>\n          <option value=\"workers\" ${(p && p.type) === 'workers' ? 'selected' : ''}>${esc(t('prov.typeWorkers'))}</option>\n        </select>\n      </div>\n      <div class=\"form-row\">\n        <div class=\"form-group\">\n          <label class=\"field-label\">${icon('pencil',13)} ${esc(t('prov.name'))}</label>\n          <input class=\"input\" id=\"pmName\" placeholder=\"${esc(t('prov.namePh'))}\" value=\"${esc(p ? p.name : '')}\" />\n        </div>\n        <div class=\"form-group\">\n          <label class=\"field-label\">${icon('globe',13)} ${esc(t('prov.baseUrl'))}</label>\n          <input class=\"input mono\" id=\"pmBase\" dir=\"ltr\" placeholder=\"${esc(t('prov.baseUrlPh'))}\" value=\"${esc(p ? p.baseUrl : '')}\" />\n          <div class=\"field-hint\">${esc(t('prov.baseUrlHint'))}</div>\n        </div>\n      </div>\n      <div class=\"form-group\">\n        <label class=\"field-label\">${icon('keys',13)} ${esc(t('prov.keys'))}</label>\n        <textarea class=\"input mono\" id=\"pmKeys\" dir=\"ltr\" placeholder=\"${esc(t('prov.keysPh'))}\">${esc(p ? p.keys.map(k => k.value).join('\\n') : '')}</textarea>\n        <div class=\"field-hint\">${esc(t('prov.keysHint'))}</div>\n      </div>\n      <div class=\"form-group\">\n        <label class=\"field-label\" style=\"justify-content:space-between\">\n          <span style=\"display:inline-flex;align-items:center;gap:6px\">${icon('model',13)} ${esc(t('prov.models'))}</span>\n          <button class=\"btn sm\" type=\"button\" id=\"pmFetch\">${icon('refresh',13)} ${esc(t('prov.fetch'))}</button>\n        </label>\n        <textarea class=\"input mono\" id=\"pmModels\" dir=\"ltr\" placeholder=\"${esc(t('prov.modelsPh'))}\">${esc(p ? (p.models || []).join('\\n') : '')}</textarea>\n        <div class=\"field-hint\">${esc(t('prov.modelsHint'))}</div>\n      </div>\n      <div class=\"form-group\">\n        <label class=\"field-label\">${icon('exchange',13)} ${esc(t('prov.mapping'))}</label>\n        <textarea class=\"input mono\" id=\"pmMapping\" dir=\"ltr\" placeholder=\"${esc(t('prov.mappingPh'))}\" style=\"min-height:60px\">${esc(mappingStr)}</textarea>\n        <div class=\"field-hint\">${esc(t('prov.mappingHint'))}</div>\n      </div>\n      <div class=\"form-row3\">\n        <div class=\"form-group\">\n          <label class=\"field-label\">${icon('percent',13)} ${esc(t('prov.weight'))}</label>\n          <input class=\"input mono\" type=\"number\" id=\"pmWeight\" min=\"1\" max=\"100\" value=\"${p ? p.weight : 10}\" />\n        </div>\n        <div class=\"form-group\">\n          <label class=\"field-label\">${icon('zap',13)} ${esc(t('prov.priority'))}</label>\n          <input class=\"input mono\" type=\"number\" id=\"pmPriority\" min=\"0\" max=\"100\" value=\"${p ? p.priority : 0}\" />\n        </div>\n        <div class=\"form-group\" style=\"display:flex;align-items:flex-end;padding-bottom:8px\">\n          <label class=\"check-row\"><input type=\"checkbox\" id=\"pmEnabled\" ${!p || p.enabled ? 'checked' : ''} /> ${esc(t('prov.enabled'))}</label>\n        </div>\n      </div>\n      <div class=\"form-group\">\n        <label class=\"field-label\">${icon('info',13)} ${esc(t('prov.notes'))}</label>\n        <input class=\"input\" id=\"pmNotes\" value=\"${esc(p ? p.notes : '')}\" />\n      </div>\n    </div>\n    <div class=\"modal-acts\">\n      <button class=\"btn\" id=\"pmCancel\">${icon('x',14)} ${esc(t('actions.cancel'))}</button>\n      <button class=\"btn primary\" id=\"pmSave\">${icon('check',14)} ${esc(t('actions.save'))}</button>\n    </div>`;\n  const bd = openModal(html, true);\n\n  const sel = id => {\n    const pr = PRESETS[id];\n    bd.querySelectorAll('.preset-tile').forEach(x => x.classList.toggle('on', x.dataset.preset === id));\n    if (bd.querySelector('#pmBase').value === '' || isNew) {\n      bd.querySelector('#pmBase').value = pr.baseUrl;\n      bd.querySelector('#pmType').value = pr.type;\n    }\n    if (!bd.querySelector('#pmName').value) bd.querySelector('#pmName').value = pr.name;\n  };\n  bd.querySelectorAll('.preset-tile').forEach(b => b.onclick = () => sel(b.dataset.preset));\n  if (isNew) sel('openai');\n  bd.querySelector('#pmCancel').onclick = closeModal;\n  bd.querySelector('#pmFetch').onclick = async () => {\n    const btn = bd.querySelector('#pmFetch');\n    btn.disabled = true;\n    try {\n      const j = await api('/providers/fetch-models-preview', 'POST', { baseUrl: bd.querySelector('#pmBase').value, type: bd.querySelector('#pmType').value, key: (bd.querySelector('#pmKeys').value.split('\\n')[0] || '').trim() });\n      if (j.models && j.models.length) { bd.querySelector('#pmModels').value = j.models.join('\\n'); toastDone(j.models.length + ' ' + t('common.model')); }\n      else {\n        /* show exactly what was called so a wrong Base URL is easy to spot */\n        const parts = [t('prov.fetchFail')];\n        if (j.httpStatus) parts.push('HTTP ' + j.httpStatus);\n        if (j.error) parts.push(j.error);\n        if (j.url) parts.push('→ ' + j.url);\n        toast(parts.join(' — '), { type: 'bad', icon: 'alert' });\n      }\n    } catch (e) { toastErr(e.data && e.data.error === 'base_url_invalid' ? t('prov.err.baseUrl') : undefined); }\n    finally { btn.disabled = false; }\n  };\n  bd.querySelector('#pmSave').onclick = async () => {\n    const payload = {\n      name: bd.querySelector('#pmName').value.trim() || 'Provider',\n      preset: (bd.querySelector('.preset-tile.on') || {}).dataset ? bd.querySelector('.preset-tile.on').dataset.preset : 'custom',\n      type: bd.querySelector('#pmType').value,\n      baseUrl: bd.querySelector('#pmBase').value.trim(),\n      keys: bd.querySelector('#pmKeys').value,\n      models: bd.querySelector('#pmModels').value,\n      modelMapping: jsonOr(bd.querySelector('#pmMapping').value, {}),\n      weight: +bd.querySelector('#pmWeight').value || 10,\n      priority: +bd.querySelector('#pmPriority').value || 0,\n      enabled: bd.querySelector('#pmEnabled').checked,\n      notes: bd.querySelector('#pmNotes').value,\n    };\n    if (payload.type === 'workers') { payload.baseUrl = 'https://workers.ai'; payload.keys = 'cf-ai-binding'; }\n    else {\n      if (!/^https?:\\/\\//i.test(payload.baseUrl)) { toastErr(t('prov.err.baseUrl')); return; }\n      if (!payload.keys.trim()) { toastErr(t('prov.err.keys')); return; }\n    }\n    try {\n      if (isNew) await api('/providers', 'POST', payload);\n      else await api('/providers/' + p.id, 'PUT', payload);\n      closeModal(); toastDone(t('prov.saved'));\n      await loadProviders(); renderChrome();\n      if (RT.view === 'providers') renderProvidersInner($('#main')); else setView(RT.view);\n    } catch (e) { toastErr(e.data && e.data.error === 'no_keys' ? t('prov.err.keys') : undefined); }\n  };\n}\nfunction jsonOr(str, dflt) { try { const v = JSON.parse(str); return v || dflt; } catch { return dflt; } }\n\n/* ==================== MODELS ==================== */\n/* capability labels + colors (mirrors the server taxonomy) */\nconst CAP_META = {\n  chat: 'cap.chat', vision: 'cap.vision', reasoning: 'cap.reasoning', code: 'cap.code',\n  websearch: 'cap.websearch', stt: 'cap.stt', tts: 'cap.tts', audiochat: 'cap.audiochat',\n  embed: 'cap.embed', rerank: 'cap.rerank', imagegen: 'cap.imagegen', video: 'cap.video', moderation: 'cap.moderation',\n};\nconst CAP_GROUP_ORDER = ['chat', 'vision', 'reasoning', 'code', 'websearch', 'audiochat', 'stt', 'tts', 'embed', 'imagegen', 'video', 'rerank', 'moderation'];\nconst CAP_CLS = {\n  vision: 'cv', reasoning: 'cr', code: 'cc', websearch: 'cw', audiochat: 'ca', stt: 'ca', tts: 'ca',\n  embed: 'ce', rerank: 'ce', imagegen: 'ci', video: 'ci', moderation: 'cm', chat: 'ce',\n};\nfunction capPills(caps, skipChat) {\n  const list = (caps || []).filter(c => !(skipChat && c === 'chat'));\n  if (!list.length && !skipChat) return '';\n  return `<span class=\"capset\">${list.map(c => `<i class=\"cpill ${CAP_CLS[c] || 'ce'}\">${esc(t(CAP_META[c] || c))}</i>`).join('')}</span>`;\n}\nfunction smartBadge(note) {\n  if (!note) return '';\n  return ` <span class=\"badge smart\" title=\"${esc(note)}\">${icon('sparkle',11)}</span>`;\n}\n\nasync function renderModels(main) {\n  main.innerHTML = `<div class=\"view\">${viewHead('model', 'nav.models', 'models.sub')}${esc(t('common.loading'))}</div>`;\n  let j;\n  try { j = await api('/models'); } catch { return; }\n  STATE.models = j.models || [];\n  STATE.overrides = j.overrides || {};\n  const draw = (q) => {\n    const cap = STATE.modelsCap || '';\n    let list = STATE.models.filter(m => !q || m.name.toLowerCase().includes(q.toLowerCase()));\n    if (cap) list = list.filter(m => (m.caps || []).includes(cap));\n    /* capability chips with live counts */\n    const counts = {};\n    for (const m of STATE.models) for (const c of (m.caps || [])) counts[c] = (counts[c] || 0) + 1;\n    const chips = [''].concat(CAP_GROUP_ORDER.filter(c => counts[c])).map(c =>\n      `<button class=\"capchip ${(c ? STATE.modelsCap === c : !STATE.modelsCap) ? 'on' : ''}\" data-cap=\"${c}\">${esc(c ? t(CAP_META[c] || c) : t('common.all'))}<span class=\"c\">${fmtNum(c ? counts[c] : STATE.models.length)}</span></button>`).join('');\n    main.innerHTML = `\n    <div class=\"view\">\n      ${viewHead('model', 'nav.models', 'models.sub', `<span class=\"badge acc\">${esc(t('models.total', { n: STATE.models.length }))}</span>`)}\n      <div class=\"keys-toolbar\">\n        <div class=\"searchbox\" style=\"max-width:420px;flex:0 1 auto\">\n          <span class=\"search-ic\">${icon('search',16)}</span>\n          <input id=\"modelsQ\" placeholder=\"${esc(t('models.search'))}\" value=\"${esc(q || '')}\" />\n        </div>\n        <div class=\"capchips\" id=\"modelsChips\">${chips}</div>\n      </div>\n      <div class=\"panel\"><div class=\"panel-body\" style=\"padding:0\">\n        ${list.length ? `<div class=\"table-wrap\"><table class=\"tbl\">\n          <thead><tr><th>${esc(t('models.name'))}</th><th>${esc(t('models.caps'))}</th><th>${esc(t('models.channels'))}</th><th>${esc(t('models.pricingIn'))}</th><th>${esc(t('models.pricingOut'))}</th><th></th></tr></thead>\n          <tbody>${list.map(m => `<tr data-model=\"${esc(m.name)}\">\n            <td class=\"td-mono td-strong\">${esc(m.name)}</td>\n            <td>${capPills(m.caps, true)}</td>\n            <td>${m.channels.map(c => `<span class=\"chip\" style=\"height:24px;font-size:.66rem;cursor:default\" title=\"${esc(c.name)}\">${esc(c.name.slice(0, 14))}</span>`).join(' ')}</td>\n            <td class=\"num\">$${m.pricing ? fmtCost(m.pricing.in, 2) : '—'}</td>\n            <td class=\"num\">$${m.pricing ? fmtCost(m.pricing.out, 2) : '—'}</td>\n            <td class=\"td-actions\"><button class=\"kr-btn\" data-price=\"${esc(m.name)}\" title=\"${esc(t('models.setDefault'))}\">${icon('wallet',13)}</button></td>\n          </tr>`).join('')}</tbody>\n        </table></div>` : `<div style=\"padding:26px;text-align:center;color:var(--text3)\">${esc(t('models.none'))}</div>`}\n      </div></div>\n    </div>`;\n    const qEl = main.querySelector('#modelsQ');\n    qEl.oninput = debounce(() => draw(qEl.value.trim()), 200);\n    main.querySelectorAll('[data-price]').forEach(b => b.onclick = () => openPricingModal(b.dataset.price));\n    main.querySelectorAll('#modelsChips [data-cap]').forEach(b => b.onclick = () => {\n      STATE.modelsCap = b.dataset.cap || '';\n      draw(q);\n    });\n  };\n  draw('');\n}\nfunction openPricingModal(model) {\n  const m = STATE.models.find(x => x.name === model);\n  const cur = (m && m.pricing) || { in: 0, out: 0 };\n  const isCustom = !!(STATE.overrides && STATE.overrides[model.toLowerCase()]);\n  const html = `\n    <div class=\"modal-head\">\n      <span class=\"mh-ic\">${icon('wallet',18)}</span>\n      <div><div class=\"modal-title mono\">${esc(model)}</div><div class=\"modal-sub\">${esc(t('models.custom'))}${isCustom ? ' ✓' : ''}</div></div>\n      <button class=\"icon-btn modal-x\">${icon('x',14)}</button>\n    </div>\n    <div class=\"modal-body\">\n      <div class=\"form-row\">\n        <div class=\"form-group\">\n          <label class=\"field-label\">${esc(t('models.pricingIn'))}</label>\n          <input class=\"input mono\" type=\"number\" step=\"0.01\" min=\"0\" id=\"prIn\" value=\"${cur.in || 0}\" dir=\"ltr\" />\n        </div>\n        <div class=\"form-group\">\n          <label class=\"field-label\">${esc(t('models.pricingOut'))}</label>\n          <input class=\"input mono\" type=\"number\" step=\"0.01\" min=\"0\" id=\"prOut\" value=\"${cur.out || 0}\" dir=\"ltr\" />\n        </div>\n      </div>\n      <div class=\"field-hint\">USD / 1M tokens — ${esc(t('models.custom'))}</div>\n    </div>\n    <div class=\"modal-acts\">\n      ${isCustom ? `<button class=\"btn danger\" id=\"prReset\">${icon('off',14)} ${esc(t('models.reset'))}</button>` : ''}\n      <button class=\"btn\" id=\"prCancel\">${icon('x',14)} ${esc(t('actions.cancel'))}</button>\n      <button class=\"btn primary\" id=\"prSave\">${icon('check',14)} ${esc(t('models.setDefault'))}</button>\n    </div>`;\n  const bd = openModal(html);\n  bd.querySelector('#prCancel').onclick = closeModal;\n  const rs = bd.querySelector('#prReset');\n  if (rs) rs.onclick = async () => {\n    try { await api('/models/pricing', 'PUT', { model, reset: true }); closeModal(); toastDone(t('models.resetOk')); renderModels($('#main')); } catch { toastErr(); }\n  };\n  bd.querySelector('#prSave').onclick = async () => {\n    try {\n      await api('/models/pricing', 'PUT', { model, in: +bd.querySelector('#prIn').value || 0, out: +bd.querySelector('#prOut').value || 0 });\n      closeModal(); toastDone(t('models.saved')); renderModels($('#main'));\n    } catch { toastErr(); }\n  };\n}\n\n/* ==================== API KEYS ==================== */\nasync function renderKeys(main) {\n  main.innerHTML = `<div class=\"view\">${viewHead('keys', 'nav.keys', 'keys.sub')}${esc(t('common.loading'))}</div>`;\n  try { await loadKeys(); } catch { return; }\n  const keys = STATE.keys;\n  main.innerHTML = `\n  <div class=\"view\">\n    ${viewHead('keys', 'nav.keys', 'keys.sub', `\n      <button class=\"btn primary\" id=\"keyAdd\">${icon('plus',15)} ${esc(t('keys.new'))}</button>`)}\n    ${keys.length ? keys.map((k, i) => keySection(k, i)).join('')\n      : emptyState('keys', t('keys.empty.title'), t('keys.empty.sub'), `<button class=\"btn primary\" id=\"keyEmptyAdd\">${icon('plus',15)} ${esc(t('keys.new'))}</button>`)}\n  </div>`;\n  const add = () => openKeyModal();\n  main.querySelector('#keyAdd').onclick = add;\n  const eadd = main.querySelector('#keyEmptyAdd');\n  if (eadd) eadd.onclick = add;\n  /* accordion toggle for key cards */\n  main.querySelectorAll('.provider[data-key]').forEach(el => {\n    el.querySelector('.prov-head').onclick = e => {\n      if (e.target.closest('button')) return;\n      el.classList.toggle('collapsed');\n      const set = new Set(UI_PREFS.collapsed || []);\n      const kid = 'k' + el.dataset.key;\n      if (el.classList.contains('collapsed')) set.add(kid); else set.delete(kid);\n      UI_PREFS.collapsed = [...set]; savePrefs();\n    };\n  });\n  main.querySelectorAll('[data-kact]').forEach(b => {\n    b.onclick = async () => {\n      const id = b.closest('[data-key]').dataset.key;\n      const k = keys.find(x => x.id === id);\n      const act = b.dataset.kact;\n      if (act === 'edit') openKeyModal(k);\n      else if (act === 'reveal') {\n        const sec = b.closest('.kr-main').querySelector('.kr-secret');\n        sec.textContent = k.key;\n        sec.classList.add('revealed');\n        b.innerHTML = icon('off', 13);\n        b.dataset.kact = 'hide';\n      } else if (act === 'hide') {\n        const sec = b.closest('.kr-main').querySelector('.kr-secret');\n        sec.textContent = k.key.slice(0, 7) + '••••••••' + k.key.slice(-4);\n        sec.classList.remove('revealed');\n        b.innerHTML = icon('eye', 13);\n        b.dataset.kact = 'reveal';\n      } else if (act === 'copy') {\n        if (await copyText(k.key)) { b.classList.add('copied'); toastDone(t('keys.copied')); setTimeout(() => b.classList.remove('copied'), 900); }\n      } else if (act === 'curl') {\n        const curl = `curl \"${location.origin}/v1/chat/completions\" \\\\\\n  -H \"Authorization: Bearer ${k.key}\" \\\\\\n  -H \"Content-Type: application/json\" \\\\\\n  -d '{\"model\":\"MODEL_NAME\",\"messages\":[{\"role\":\"user\",\"content\":\"Hello\"}]}'`;\n        if (await copyText(curl)) toastDone(t('copy.curl'));\n      } else if (act === 'env') {\n        const env = `OPENAI_API_KEY=${k.key}\\nOPENAI_BASE_URL=${location.origin}/v1`;\n        if (await copyText(env)) toastDone(t('copy.env'));\n      } else if (act === 'regen') {\n        if (await confirmDialog({ text: esc(t('keys.confirmRegen')) })) {\n          try { const j = await api('/keys/' + id + '/regenerate', 'POST', {}); showKeyCreated(j.key); await loadKeys(); renderKeys(main); renderChrome(); } catch { toastErr(); }\n        }\n      } else if (act === 'reset') {\n        try { await api('/keys/' + id + '/reset-usage', 'POST', {}); toastDone(t('set.reset.done')); await loadKeys(); renderKeys(main); } catch { toastErr(); }\n      } else if (act === 'del') {\n        if (await confirmDialog({ text: esc(t('keys.confirmDel', { name: k.name })) })) {\n          try { await api('/keys/' + id, 'DELETE'); toastDone(t('keys.deleted')); await loadKeys(); renderKeys(main); renderChrome(); } catch { toastErr(); }\n        }\n      } else if (act === 'toggle') {\n        try { await api('/keys/' + id, 'PUT', { enabled: !k.enabled }); await loadKeys(); renderKeys(main); renderChrome(); } catch { toastErr(); }\n      }\n    };\n  });\n}\nfunction usageBarHTML(k) {\n  const rows = [];\n  const bar = (used, limit, label, unit) => {\n    if (!limit) return '';\n    const p = Math.min(100, Math.round(used / limit * 100));\n    const cls = p >= 95 ? 'bad' : p >= 80 ? 'warn' : 'ok';\n    rows.push(p);\n    return `<div class=\"usage-row\">\n      <span class=\"ur-ic\">${icon(unit === 'usd' ? 'wallet' : unit === 'tok' ? 'model' : 'zap', 13)}</span>\n      <div class=\"usage-bar ${cls}\"><i style=\"width:${Math.max(3, p)}%\"></i></div>\n      <span class=\"ur-txt\"><b>${p}%</b> · ${esc(label)}</span>\n    </div>`;\n  };\n  const inner =\n    bar(k.usedUsd, k.quotaUsd, t('keys.usageCost', { used: fmtCost(k.usedUsd), limit: fmtCost(k.quotaUsd) }), 'usd') +\n    bar(k.usedTokens, k.quotaTokens, t('keys.usageTokens', { used: fmtNum(k.usedTokens), limit: fmtNum(k.quotaTokens) }), 'tok') +\n    bar(k.usedRequests, k.quotaRequests, t('keys.usageReqs', { used: fmtNum(k.usedRequests), limit: fmtNum(k.quotaRequests) }), 'req');\n  return inner || `<div class=\"usage-row\"><span class=\"ur-ic\">${icon('zap',13)}</span><span class=\"ur-txt\">${esc(t('keys.requestsUsed', { n: fmtNum(k.usedRequests) }))} · ${esc(t('keys.unlimited'))}</span></div>`;\n}\nfunction keySection(k, i) {\n  const expired = k.expiresAt && new Date(k.expiresAt + (String(k.expiresAt).length === 10 ? 'T23:59:59' : '')).getTime() < Date.now();\n  return `\n  <div class=\"provider ${UI_PREFS.collapsed && UI_PREFS.collapsed.includes('k' + k.id) ? 'collapsed' : ''}\" data-key=\"${k.id}\" style=\"animation-delay:${Math.min(i * 40, 320)}ms\">\n    <div class=\"prov-head\">\n      <span class=\"prov-chev\">${icon('chevron',16)}</span>\n      <span class=\"provider-mark\">${mark('custom', 23)}</span>\n      <div class=\"prov-info\">\n        <div class=\"prov-line\">\n          <span class=\"status-dot ${expired ? 'invalid' : k.enabled ? 'valid' : 'unknown'}\"></span>\n          <span class=\"provider-name\">${esc(k.name)}</span>\n          ${expired ? `<span class=\"badge bad\">${esc(t('common.expired'))}</span>` : ''}\n          ${!k.enabled ? `<span class=\"badge idle\">${esc(t('common.disabled'))}</span>` : ''}\n          ${k.rpmLimit ? `<span class=\"pm-badge\">${k.rpmLimit} RPM</span>` : ''}\n          ${(k.allowedModels || []).length ? `<span class=\"pm-badge\">${icon('filter',10)} ${(k.allowedModels || []).length} ${esc(t('models.name'))}</span>` : ''}\n        </div>\n        <div class=\"prov-line\"><span class=\"provider-url mono\">${esc(k.key.slice(0, 10) + '••••••' + k.key.slice(-4))}</span>\n          <span class=\"pm-badge\">${icon('activity',10)} ${esc(t('keys.lastUsed'))}: ${esc(k.lastUsedAt ? relTime(k.lastUsedAt) : t('keys.never'))}</span>\n        </div>\n      </div>\n      <div class=\"prov-acts\">\n        <button class=\"kr-btn ${k.enabled ? '' : ''}\" data-kact=\"toggle\" title=\"${esc(k.enabled ? t('actions.disable') : t('actions.enable'))}\">${icon(k.enabled ? 'check' : 'off',13)}</button>\n        <button class=\"kr-btn\" data-kact=\"copy\" title=\"${esc(t('actions.copy'))}\">${icon('copy',13)}</button>\n        <button class=\"kr-btn\" data-kact=\"edit\" title=\"${esc(t('actions.edit'))}\">${icon('pencil',13)}</button>\n        <button class=\"kr-btn danger\" data-kact=\"del\" title=\"${esc(t('actions.delete'))}\">${icon('trash',13)}</button>\n      </div>\n    </div>\n    <div class=\"keys-wrap\"><div class=\"keys-inner\">\n      <div class=\"keyrow\" style=\"background:var(--paper)\">\n        <div class=\"kr-main\">\n          <span class=\"status-dot ${k.enabled ? 'valid' : 'unknown'}\"></span>\n          <span class=\"kr-label\">sk-gp</span>\n          <span class=\"kr-secret\">${esc(k.key.slice(0, 7) + '••••••••' + k.key.slice(-4))}</span>\n          <button class=\"kr-btn\" data-kact=\"reveal\" title=\"${esc(t('keys.reveal'))}\">${icon('eye',13)}</button>\n          <button class=\"kr-btn\" data-kact=\"env\" title=\"${esc(t('keys.copyEnv'))}\">${icon('terminal',13)}</button>\n          <button class=\"kr-btn\" data-kact=\"curl\" title=\"${esc(t('keys.copyCurl'))}\">${icon('command',13)}</button>\n        </div>\n      </div>\n      ${usageBarHTML(k)}\n      ${(k.allowedModels || []).length ? `<div class=\"kr-note\">${icon('filter',12)} ${esc((k.allowedModels || []).join(' · '))}</div>` : ''}\n      ${k.expiresAt ? `<div class=\"kr-note\">${icon('calendar',12)} ${esc(fmtDate(k.expiresAt))}</div>` : ''}\n      ${k.note ? `<div class=\"kr-note\">${icon('info',12)} ${esc(k.note)}</div>` : ''}\n      <div class=\"kc-acts\">\n        <button class=\"btn sm\" data-kact=\"regen\">${icon('refresh',13)} ${esc(t('keys.regenerate'))}</button>\n        <button class=\"btn sm\" data-kact=\"reset\">${icon('gauge',13)} ${esc(t('keys.resetUsage'))}</button>\n      </div>\n    </div></div>\n  </div>`;\n}\nfunction openKeyModal(k) {\n  const isNew = !k;\n  const html = `\n    <div class=\"modal-head\">\n      <span class=\"mh-ic\">${icon('keys',18)}</span>\n      <div><div class=\"modal-title\">${esc(isNew ? t('keys.new') : t('keys.edit'))}</div><div class=\"modal-sub\">${esc(t('keys.sub'))}</div></div>\n      <button class=\"icon-btn modal-x\">${icon('x',14)}</button>\n    </div>\n    <div class=\"modal-body\">\n      <div class=\"form-group\">\n        <label class=\"field-label\">${esc(t('keys.name'))} *</label>\n        <input class=\"input\" id=\"kmName\" placeholder=\"${esc(t('keys.namePh'))}\" value=\"${esc(k ? k.name : '')}\" />\n      </div>\n      <div class=\"form-row\">\n        <div class=\"form-group\">\n          <label class=\"field-label\">${esc(t('keys.quotaUsd'))} (0 = ${esc(t('keys.unlimited'))})</label>\n          <input class=\"input mono\" type=\"number\" min=\"0\" step=\"0.5\" id=\"kmQuotaUsd\" value=\"${k ? k.quotaUsd : 0}\" dir=\"ltr\" />\n        </div>\n        <div class=\"form-group\">\n          <label class=\"field-label\">${esc(t('keys.rpm'))} (0 = ${esc(t('keys.unlimited'))})</label>\n          <input class=\"input mono\" type=\"number\" min=\"0\" id=\"kmRpm\" value=\"${k ? k.rpmLimit : 0}\" dir=\"ltr\" />\n        </div>\n      </div>\n      <div class=\"form-row\">\n        <div class=\"form-group\">\n          <label class=\"field-label\">${esc(t('keys.quotaTokens'))} (0 = ${esc(t('keys.unlimited'))})</label>\n          <input class=\"input mono\" type=\"number\" min=\"0\" id=\"kmQuotaTok\" value=\"${k ? k.quotaTokens : 0}\" dir=\"ltr\" />\n        </div>\n        <div class=\"form-group\">\n          <label class=\"field-label\">${esc(t('keys.quotaRequests'))} (0 = ${esc(t('keys.unlimited'))})</label>\n          <input class=\"input mono\" type=\"number\" min=\"0\" id=\"kmQuotaReq\" value=\"${k ? k.quotaRequests : 0}\" dir=\"ltr\" />\n        </div>\n      </div>\n      <div class=\"form-row\">\n        <div class=\"form-group\">\n          <label class=\"field-label\">${esc(t('keys.expires'))}</label>\n          <input class=\"input mono\" type=\"date\" id=\"kmExpires\" value=\"${k && k.expiresAt ? String(k.expiresAt).slice(0, 10) : ''}\" dir=\"ltr\" />\n        </div>\n        <div class=\"form-group\" style=\"display:flex;align-items:flex-end;padding-bottom:8px\">\n          <label class=\"check-row\"><input type=\"checkbox\" id=\"kmEnabled\" ${!k || k.enabled ? 'checked' : ''} /> ${esc(t('keys.enabled'))}</label>\n        </div>\n      </div>\n      <div class=\"form-group\">\n        <label class=\"field-label\">${esc(t('keys.allowed'))}</label>\n        <textarea class=\"input mono\" id=\"kmAllowed\" dir=\"ltr\" placeholder=\"${esc(t('keys.allowedPh'))}\">${esc(k ? (k.allowedModels || []).join('\\n') : '')}</textarea>\n      </div>\n      <div class=\"form-group\">\n        <label class=\"field-label\">${esc(t('keys.note'))}</label>\n        <input class=\"input\" id=\"kmNote\" value=\"${esc(k ? k.note : '')}\" />\n      </div>\n    </div>\n    <div class=\"modal-acts\">\n      <button class=\"btn\" id=\"kmCancel\">${icon('x',14)} ${esc(t('actions.cancel'))}</button>\n      <button class=\"btn primary\" id=\"kmSave\">${icon('check',14)} ${esc(t('actions.save'))}</button>\n    </div>`;\n  const bd = openModal(html, true);\n  bd.querySelector('#kmCancel').onclick = closeModal;\n  bd.querySelector('#kmSave').onclick = async () => {\n    const name = bd.querySelector('#kmName').value.trim();\n    if (!name) { toastErr(t('keys.err.name')); return; }\n    const payload = {\n      name, quotaUsd: +bd.querySelector('#kmQuotaUsd').value || 0,\n      rpmLimit: +bd.querySelector('#kmRpm').value || 0,\n      quotaTokens: +bd.querySelector('#kmQuotaTok').value || 0,\n      quotaRequests: +bd.querySelector('#kmQuotaReq').value || 0,\n      expiresAt: bd.querySelector('#kmExpires').value || null,\n      allowedModels: bd.querySelector('#kmAllowed').value,\n      enabled: bd.querySelector('#kmEnabled').checked,\n      note: bd.querySelector('#kmNote').value,\n    };\n    try {\n      const j = await api('/keys' + (isNew ? '' : '/' + k.id), isNew ? 'POST' : 'PUT', payload);\n      closeModal(); toastDone(t('keys.saved'));\n      await loadKeys(); renderChrome();\n      if (isNew && j.key) showKeyCreated(j.key);\n      renderKeys($('#main'));\n    } catch { toastErr(); }\n  };\n}\nfunction showKeyCreated(k) {\n  const html = `\n    <div class=\"modal-head\">\n      <span class=\"mh-ic\" style=\"color:var(--ok);border-color:var(--ok)\">${icon('check',18)}</span>\n      <div><div class=\"modal-title\">${esc(t('keys.created_title'))}</div><div class=\"modal-sub\">${esc(t('keys.created_sub'))}</div></div>\n      <button class=\"icon-btn modal-x\">${icon('x',14)}</button>\n    </div>\n    <div class=\"modal-body\">\n      <div class=\"kc-secret\">\n        <span class=\"ks-val revealed\">${esc(k.key)}</span>\n        <button class=\"ks-btn\" id=\"kcCopy\">${icon('copy',13)}</button>\n      </div>\n    </div>\n    <div class=\"modal-acts\">\n      <button class=\"btn primary block\" id=\"kcDone\" style=\"width:100%\">${icon('check',14)} ${esc(t('actions.close'))}</button>\n    </div>`;\n  const bd = openModal(html);\n  bd.querySelector('#kcCopy').onclick = async () => { if (await copyText(k.key)) toastDone(t('keys.copied')); };\n  bd.querySelector('#kcDone').onclick = closeModal;\n}\n\n/* ==================== LOGS ==================== */\nasync function renderLogs(main) {\n  const f = STATE.logsFilters;\n  main.innerHTML = `<div class=\"view\">${viewHead('list', 'nav.logs', 'logs.sub')}${esc(t('common.loading'))}</div>`;\n  await Promise.all([loadProviders(), loadKeys()]).catch(() => {});\n  const models = [...new Set(STATE.providers.flatMap(p => p.models || []))].sort();\n  main.innerHTML = `\n  <div class=\"view\">\n    ${viewHead('list', 'nav.logs', 'logs.sub', `\n      <div class=\"top-actions\">\n        <button class=\"btn\" id=\"logCleanup\">${icon('off',14)} ${esc(t('logs.cleanup'))}</button>\n        <button class=\"btn\" id=\"logCsv\">${icon('download',14)} ${esc(t('logs.exportCsv'))}</button>\n        <button class=\"btn danger\" id=\"logClear\">${icon('trash',14)} ${esc(t('logs.clearAll'))}</button>\n      </div>`)}\n    <div class=\"keys-toolbar\">\n      <select class=\"input\" id=\"lfKey\" style=\"width:auto\"><option value=\"\">${esc(t('logs.allKeys'))}</option>${STATE.keys.map(k => `<option value=\"${k.id}\" ${f.key === k.id ? 'selected' : ''}>${esc(k.name)}</option>`).join('')}</select>\n      <select class=\"input\" id=\"lfProvider\" style=\"width:auto\"><option value=\"\">${esc(t('logs.allProviders'))}</option>${STATE.providers.map(p => `<option value=\"${p.id}\" ${f.provider === p.id ? 'selected' : ''}>${esc(p.name)}</option>`).join('')}</select>\n      <select class=\"input\" id=\"lfModel\" style=\"width:auto;max-width:180px\"><option value=\"\">${esc(t('logs.allModels'))}</option>${models.map(m => `<option value=\"${esc(m)}\" ${f.model === m ? 'selected' : ''}>${esc(m)}</option>`).join('')}</select>\n      <select class=\"input\" id=\"lfStatus\" style=\"width:auto\">\n        <option value=\"\">${esc(t('common.all'))}</option>\n        <option value=\"ok\" ${f.status === 'ok' ? 'selected' : ''}>${esc(t('logs.okOnly'))}</option>\n        <option value=\"error\" ${f.status === 'error' ? 'selected' : ''}>${esc(t('logs.errOnly'))}</option>\n      </select>\n      <input class=\"input\" type=\"date\" id=\"lfFrom\" value=\"${esc(f.from || '')}\" style=\"width:auto\" dir=\"ltr\" title=\"${esc(t('logs.from'))}\" />\n      <input class=\"input\" type=\"date\" id=\"lfTo\" value=\"${esc(f.to || '')}\" style=\"width:auto\" dir=\"ltr\" title=\"${esc(t('logs.to'))}\" />\n      <input class=\"input\" id=\"lfQ\" placeholder=\"${esc(t('common.search'))}\" value=\"${esc(f.q || '')}\" style=\"width:150px\" />\n      <button class=\"btn sm\" id=\"lfClear\">${icon('x',13)} ${esc(t('logs.clear'))}</button>\n    </div>\n    <div class=\"panel\"><div class=\"panel-body\" style=\"padding:0\" id=\"logTableWrap\">${esc(t('common.loading'))}</div>\n      <div class=\"pager\" id=\"logPager\"></div>\n    </div>\n  </div>`;\n  const collect = () => {\n    f.key = $('#lfKey').value; f.provider = $('#lfProvider').value; f.model = $('#lfModel').value;\n    f.status = $('#lfStatus').value; f.from = $('#lfFrom').value; f.to = $('#lfTo').value; f.q = $('#lfQ').value.trim();\n    f.page = 1;\n  };\n  const loadLogs = async () => {\n    const wrap = main.querySelector('#logTableWrap');\n    wrap.innerHTML = `<div style=\"padding:20px;text-align:center;color:var(--text3)\">${esc(t('common.loading'))}</div>`;\n    const params = new URLSearchParams();\n    for (const k of ['key','provider','model','status','from','to','q']) if (f[k]) params.set(k, f[k]);\n    params.set('page', f.page); params.set('perPage', f.perPage);\n    let j;\n    try { j = await api('/logs?' + params.toString()); } catch { return; }\n    STATE.logs = j;\n    const rows = j.logs || [];\n    if (!rows.length) { wrap.innerHTML = `<div style=\"padding:26px;text-align:center;color:var(--text3)\">${esc(t('logs.empty'))}</div>`; }\n    else {\n      wrap.innerHTML = `<div class=\"table-wrap\"><table class=\"tbl\">\n        <thead><tr><th>${esc(t('common.time'))}</th><th>${esc(t('common.key'))}</th><th>${esc(t('common.provider'))}</th><th>${esc(t('common.model'))}</th><th>${esc(t('logs.in'))}</th><th>${esc(t('logs.out'))}</th><th>${esc(t('common.cost'))}</th><th>${esc(t('logs.latency'))}</th><th>${esc(t('common.status'))}</th><th></th></tr></thead>\n        <tbody>${rows.map(r => `<tr>\n          <td class=\"td-mono\">${esc(fmtDateTime(r.ts))}</td>\n          <td class=\"td-strong\">${esc(r.key_name || '—')}</td>\n          <td>${esc(r.provider_name || '—')}</td>\n          <td class=\"td-mono\">${esc(r.model)}${r.stream ? ' <span class=\"badge idle\" style=\"font-size:.56rem\">SSE</span>' : ''}${smartBadge(r.smart_route)}</td>\n          <td class=\"num\">${fmtNum(r.input_tokens)}</td>\n          <td class=\"num\">${fmtNum(r.output_tokens)}</td>\n          <td class=\"num\">$${fmtCost(r.cost)}</td>\n          <td class=\"num\">${fmtNum(r.latency_ms)}ms</td>\n          <td>${r.ok ? `<span class=\"badge ok\">${r.status_code}</span>` : `<span class=\"badge bad\">${r.status_code}</span>`}</td>\n          <td class=\"td-actions\">${r.error ? `<button class=\"kr-btn\" title=\"${esc(r.error.slice(0,200))}\">${icon('alert',13)}</button>` : ''}</td>\n        </tr>`).join('')}</tbody></table></div>`;\n    }\n    const pages = Math.ceil(j.total / f.perPage);\n    main.querySelector('#logPager').innerHTML = `\n      <span class=\"pg-info\">${esc(t('logs.totalFound', { n: fmtNum(j.total) }))}</span>\n      <button class=\"btn sm\" id=\"pgPrev\" ${f.page <= 1 ? 'disabled' : ''}>${icon('chevron',13)} ${esc(t('common.prev'))}</button>\n      <span class=\"pg-info\">${f.page} / ${pages || 1}</span>\n      <button class=\"btn sm\" id=\"pgNext\" ${f.page >= pages ? 'disabled' : ''}>${esc(t('common.next'))} ${icon('chevron',13)}</button>`;\n    const prev = main.querySelector('#pgPrev'), next = main.querySelector('#pgNext');\n    if (prev) prev.onclick = () => { f.page--; loadLogs(); };\n    if (next) next.onclick = () => { f.page++; loadLogs(); };\n  };\n  ['#lfKey','#lfProvider','#lfModel','#lfStatus','#lfFrom','#lfTo'].forEach(s => { $(s).onchange = () => { collect(); loadLogs(); }; });\n  $('#lfQ').onkeydown = e => { if (e.key === 'Enter') { collect(); loadLogs(); } };\n  $('#lfClear').onclick = () => { for (const k of ['key','provider','model','status','from','to','q']) delete f[k]; renderLogs(main); };\n  main.querySelector('#logCleanup').onclick = async () => { try { await api('/logs/cleanup', 'POST', {}); toastDone(t('set.reset.done')); loadLogs(); } catch { toastErr(); } };\n  main.querySelector('#logClear').onclick = async () => {\n    if (await confirmDialog({ text: esc(t('logs.confirmClear')), danger: true })) {\n      try { await api('/logs', 'DELETE'); toastDone(t('set.reset.done')); loadLogs(); } catch { toastErr(); }\n    }\n  };\n  main.querySelector('#logCsv').onclick = async () => {\n    const params = new URLSearchParams();\n    for (const k of ['key','provider','model','status','from','to','q']) if (f[k]) params.set(k, f[k]);\n    params.set('page', 1); params.set('perPage', 200);\n    try {\n      const j = await api('/logs?' + params.toString());\n      const rows = j.logs || [];\n      const head = 'time,key,provider,model,input,output,cost_usd,latency_ms,status,stream,smart_route,error';\n      const csv = [head, ...rows.map(r => [\n        r.ts, r.key_name, r.provider_name, r.model, r.input_tokens, r.output_tokens, r.cost, r.latency_ms, r.status_code, r.stream ? 'yes' : 'no', '\"' + String(r.smart_route || '').replace(/\"/g, '\"\"') + '\"', '\"' + String(r.error || '').replace(/\"/g, '\"\"').slice(0, 200) + '\"',\n      ].join(','))].join('\\n');\n      downloadFile('api-router-logs.csv', csv, 'text/csv');\n    } catch { toastErr(); }\n  };\n  loadLogs();\n}\nfunction downloadFile(name, content, type) {\n  const blob = new Blob([content], { type: type || 'application/json' });\n  const url = URL.createObjectURL(blob);\n  const a = document.createElement('a');\n  a.href = url; a.download = name;\n  document.body.appendChild(a); a.click();\n  setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 400);\n}\nasync function exportBackup() {\n  try {\n    const j = await api('/export');\n    downloadFile('api-panel-backup-' + new Date().toISOString().slice(0, 10) + '.json', JSON.stringify(j, null, 2));\n    toastDone(t('set.export'));\n  } catch { toastErr(); }\n}\n\n/* ==================== USAGE ==================== */\nasync function renderUsage(main) {\n  main.innerHTML = `<div class=\"view\">${viewHead('chart', 'nav.usage', 'usage.sub')}${esc(t('common.loading'))}</div>`;\n  let j;\n  try { j = await api('/stats?days=' + RT.range); } catch { return; }\n  STATE.stats = j;\n  const groups = {\n    key: { title: t('usage.byKey'), rows: (j.byKey || []) },\n    model: { title: t('usage.byModel'), rows: (j.byModel || []) },\n    provider: { title: t('usage.byProvider'), rows: (j.byProvider || []) },\n  };\n  const g = groups[RT.usageGroup] || groups.key;\n  const maxReq = Math.max(1, ...g.rows.map(r => r.requests));\n  main.innerHTML = `\n  <div class=\"view\">\n    ${viewHead('chart', 'nav.usage', 'usage.sub', `\n      <div class=\"dash-range\">\n        ${[7,14,30].map(d => `<button class=\"${RT.range === d ? 'on' : ''}\" data-range=\"${d}\">${t('dash.days' + d)}</button>`).join('')}\n      </div>`)}\n    <div class=\"keys-toolbar\">\n      <div class=\"seg\" id=\"usageSeg\">\n        <button data-g=\"key\" class=\"${RT.usageGroup === 'key' ? 'on' : ''}\">${esc(t('usage.byKey'))}</button>\n        <button data-g=\"model\" class=\"${RT.usageGroup === 'model' ? 'on' : ''}\">${esc(t('usage.byModel'))}</button>\n        <button data-g=\"provider\" class=\"${RT.usageGroup === 'provider' ? 'on' : ''}\">${esc(t('usage.byProvider'))}</button>\n      </div>\n    </div>\n    <div class=\"stat-grid\">\n      <div class=\"stat-card\"><div class=\"sc-ic\">${icon('zap',16)}</div><div class=\"sc-val\">${fmtNum(j.totals.requests)}</div><div class=\"sc-label\">${esc(t('usage.requestCount'))}</div></div>\n      <div class=\"stat-card\"><div class=\"sc-ic\">${icon('model',16)}</div><div class=\"sc-val\">${fmtNum(j.totals.tokens)}</div><div class=\"sc-label\">${esc(t('usage.tokenCount'))}</div></div>\n      <div class=\"stat-card\"><div class=\"sc-ic\">${icon('wallet',16)}</div><div class=\"sc-val\">$${fmtCost(j.totals.cost)}</div><div class=\"sc-label\">${esc(t('usage.costCount'))}</div></div>\n      <div class=\"stat-card\"><div class=\"sc-ic\">${icon('alert',16)}</div><div class=\"sc-val\">${fmtNum(j.totals.errors)}</div><div class=\"sc-label\">${esc(t('dash.errors'))}</div></div>\n    </div>\n    <div class=\"panel\">\n      <div class=\"panel-head\">${icon('chart',16)} ${esc(g.title)}</div>\n      <div class=\"panel-body\" style=\"padding:0\">\n        ${g.rows.length ? `<div class=\"table-wrap\"><table class=\"tbl\">\n          <thead><tr><th>${esc(t('common.key'))}</th><th style=\"width:34%\">${esc(t('usage.requestCount'))}</th><th>${esc(t('usage.tokenCount'))}</th><th>${esc(t('usage.costCount'))}</th></tr></thead>\n          <tbody>${g.rows.map(r => `<tr>\n            <td class=\"td-strong\">${esc(r.name)}</td>\n            <td><div style=\"display:flex;align-items:center;gap:8px\"><div class=\"usage-bar ok\" style=\"flex:1;min-width:60px\"><i style=\"width:${Math.max(3, Math.round(r.requests / maxReq * 100))}%\"></i></div><span class=\"num\" style=\"font-size:.72rem\">${fmtNum(r.requests)}</span></div></td>\n            <td class=\"num\">${fmtNum(r.tokens)}</td>\n            <td class=\"num\">$${fmtCost(r.cost)}</td>\n          </tr>`).join('')}</tbody>\n        </table></div>` : `<div style=\"padding:26px;text-align:center;color:var(--text3)\">${esc(t('usage.noData'))}</div>`}\n      </div>\n    </div>\n  </div>`;\n  main.querySelectorAll('[data-range]').forEach(b => b.onclick = () => { RT.range = +b.dataset.range; renderUsage(main); });\n  main.querySelectorAll('#usageSeg button').forEach(b => b.onclick = () => { RT.usageGroup = b.dataset.g; renderUsage(main); });\n}\n\n/* ==================== DOCS ==================== */\nfunction renderDocs(main) {\n  const origin = location.origin;\n  const key = STATE.keys.find(k => k.enabled) || STATE.keys[0];\n  const keyVal = key ? key.key : 'sk-gp-YOUR-KEY';\n  const model = STATE.models && STATE.models[0] ? STATE.models[0].name : 'MODEL_NAME';\n  const endpoints = [\n    ['POST', '/v1/chat/completions', 'OpenAI Chat (stream + tools)'],\n    ['POST', '/v1/messages', 'Anthropic Messages'],\n    ['POST', '/v1beta/models/{model}:generateContent', 'Gemini native'],\n    ['POST', '/v1beta/models/{model}:streamGenerateContent', 'Gemini streaming'],\n    ['GET', '/v1/models', 'Model list'],\n    ['POST', '/v1/embeddings', 'Embeddings'],\n    ['POST', '/v1/responses', 'OpenAI Responses API'],\n    ['POST', '/v1/images/generations', 'Image generation'],\n    ['POST', '/v1/audio/speech', 'Text to speech'],\n    ['POST', '/v1/audio/transcriptions', 'Speech to text'],\n    ['*', '/openai/* · /anthropic/* · /gemini/*', 'Prefix aliases'],\n  ];\n  const code = (id, txt) => `\n    <div class=\"code-block\"><pre id=\"${id}\">${esc(txt)}</pre>\n      <button class=\"cb-copy\" data-code=\"${id}\">${icon('copy',13)}</button>\n    </div>`;\n  main.innerHTML = `\n  <div class=\"view\">\n    ${viewHead('book', 'nav.docs', 'docs.sub')}\n    <div class=\"panel\" style=\"margin-bottom:14px\">\n      <div class=\"panel-head\">${icon('globe',16)} ${esc(t('docs.baseUrl'))}</div>\n      <div class=\"panel-body\">\n        <div class=\"kc-secret\" style=\"max-width:520px\">\n          <span class=\"ks-val revealed\" style=\"font-weight:700\">${esc(origin)}</span>\n          <button class=\"ks-btn\" id=\"docsCopyBase\">${icon('copy',13)}</button>\n        </div>\n        ${STATE.keys.length ? `\n        <div style=\"margin-top:12px;display:flex;align-items:center;gap:10px;flex-wrap:wrap\">\n          <span style=\"font-size:.78rem;color:var(--text3)\">${esc(t('docs.selectKey'))}</span>\n          <select class=\"input\" id=\"docsKey\" style=\"width:auto;min-width:180px\">${STATE.keys.map(k => `<option value=\"${esc(k.key)}\" ${k.id === (key && key.id) ? 'selected' : ''}>${esc(k.name)}</option>`).join('')}</select>\n        </div>` : `<div class=\"field-hint\" style=\"margin-top:10px\">${esc(t('docs.noKeys'))}</div>`}\n        <div class=\"field-hint\" style=\"margin-top:12px\">${esc(t('docs.clients'))}</div>\n      </div>\n    </div>\n    <div class=\"panel\" style=\"margin-bottom:14px\">\n      <div class=\"panel-head\">${icon('command',16)} ${esc(t('docs.endpoints'))}</div>\n      <div class=\"panel-body docs-list\" style=\"padding:12px 18px\">\n        ${endpoints.map(e => `<div class=\"docs-item\">\n          <span class=\"di-method\">${e[0]}</span><span class=\"di-path\">${esc(e[1])}</span>\n          <span class=\"di-desc\">${esc(e[2])}</span>\n        </div>`).join('')}\n      </div>\n    </div>\n    <div class=\"panel\">\n      <div class=\"panel-head\">${icon('terminal',16)} ${esc(t('docs.examples'))}</div>\n      <div class=\"panel-body\" style=\"padding-bottom:18px\">\n        ${code('exCurl', `curl ${origin}/v1/chat/completions \\\\\\n  -H \"Authorization: Bearer ${keyVal}\" \\\\\\n  -H \"Content-Type: application/json\" \\\\\\n  -d '{\"model\":\"${model}\",\"messages\":[{\"role\":\"user\",\"content\":\"Hello API Router!\"}]}'`)}\n        ${code('exJs', `// JavaScript / OpenAI SDK\\nimport OpenAI from \"openai\";\\n\\nconst client = new OpenAI({\\n  apiKey: \"${keyVal}\",\\n  baseURL: \"${origin}/v1\",\\n});\\n\\nconst res = await client.chat.completions.create({\\n  model: \"${model}\",\\n  messages: [{ role: \"user\", content: \"Hello!\" }],\\n});\\nconsole.log(res.choices[0].message.content);`)}\n        ${code('exPy', `# Python / openai SDK\\nfrom openai import OpenAI\\n\\nclient = OpenAI(\\n    api_key=\"${keyVal}\",\\n    base_url=\"${origin}/v1\",\\n)\\n\\nresp = client.chat.completions.create(\\n    model=\"${model}\",\\n    messages=[{\"role\": \"user\", \"content\": \"Hello!\"}],\\n)\\nprint(resp.choices[0].message.content)`)}\n        ${code('exAnthropic', `# Anthropic SDK\\nfrom anthropic import Anthropic\\n\\nclient = Anthropic(\\n    api_key=\"${keyVal}\",\\n    base_url=\"${origin}\",\\n)\\n\\nmsg = client.messages.create(\\n    model=\"${model}\",\\n    max_tokens=512,\\n    messages=[{\"role\": \"user\", \"content\": \"Hello!\"}],\\n)\\nprint(msg.content[0].text)`)}\n      </div>\n    </div>\n  </div>`;\n  main.querySelector('#docsCopyBase').onclick = async () => { if (await copyText(origin)) toastDone(t('actions.copied')); };\n  const sel = main.querySelector('#docsKey');\n  if (sel) sel.onchange = () => renderDocs(main);\n  main.querySelectorAll('.cb-copy').forEach(b => b.onclick = async () => {\n    const txt = document.getElementById(b.dataset.code).textContent;\n    if (await copyText(txt)) { b.classList.add('copied'); toastDone(t('actions.copied')); setTimeout(() => b.classList.remove('copied'), 900); }\n  });\n}\n\n/* ==================== CLOUDFLARE WORKERS AI ==================== */\nasync function renderWorkersAI(main) {\n  main.innerHTML = `<div class=\"view\">${viewHead('sparkle', 'nav.workersai', 'wa.sub')}<div class=\"panel\"><div class=\"panel-body\">${esc(t('common.loading'))}</div></div></div>`;\n  let j;\n  try { j = await api('/workers-ai'); } catch { return; }\n  const binding = !!j.binding;\n  const prov = j.provider;\n  const models = j.models || [];\n\n  main.innerHTML = `\n  <div class=\"view\">\n    ${viewHead('sparkle', 'nav.workersai', 'wa.sub')}\n\n    <div class=\"panel\" style=\"margin-bottom:14px\">\n      <div class=\"panel-head\">${icon('sparkle',16)} ${esc(t('wa.status'))}</div>\n      <div class=\"panel-body\">\n        <div class=\"set-row\">\n          <div class=\"sr-info\">\n            <div class=\"sr-title\">${esc(t('wa.binding'))}</div>\n            <div class=\"sr-sub\">${binding ? esc(t('wa.bindingOn')) : esc(t('wa.bindingOff'))}</div>\n          </div>\n          ${binding\n            ? `<span class=\"badge ok\">${icon('check',11)} ${esc(t('wa.bound'))}</span>`\n            : `<span class=\"badge bad\">${icon('alert',11)} ${esc(t('wa.notBound'))}</span>`}\n        </div>\n        ${binding ? `\n        <div class=\"set-row\">\n          <div class=\"sr-info\">\n            <div class=\"sr-title\">${esc(t('wa.channel'))}</div>\n            <div class=\"sr-sub\">${prov ? esc(prov.name) + ' — ' + (prov.models || []).length + ' ' + esc(t('common.model')) : esc(t('wa.noChannel'))}</div>\n          </div>\n          <div class=\"chipbar\">\n            ${prov && prov.enabled\n              ? `<button class=\"btn\" id=\"waDisable\">${icon('off',13)} ${esc(t('actions.disable'))}</button>`\n              : `<button class=\"btn primary\" id=\"waEnable\">${icon('plus',13)} ${esc(t('wa.enable'))}</button>`}\n            ${prov ? `<button class=\"btn\" id=\"waTest\">${icon('zap',13)} ${esc(t('prov.test'))}</button>` : ''}\n            <button class=\"btn\" id=\"waRefreshModels\">${icon('refresh',13)} ${esc(t('wa.refreshModels'))}</button>\n          </div>\n        </div>` : ''}\n        ${!binding ? `<div class=\"kr-note\">${icon('info',12)} ${esc(t('wa.howTo'))}</div>` : ''}\n      </div>\n    </div>\n\n    <div class=\"panel\">\n      <div class=\"panel-head\">${icon('model',16)} ${esc(t('wa.models'))} <span class=\"badge acc\" style=\"margin-inline-start:8px\">${models.length}</span></div>\n      <div class=\"panel-body\" style=\"padding:0\">\n        <div class=\"table-wrap\"><table class=\"tbl\">\n          <thead><tr><th>${esc(t('models.name'))}</th><th>${esc(t('wa.kind'))}</th><th>${esc(t('common.status'))}</th></tr></thead>\n          <tbody>${models.map(m => {\n            const kind = /bge|embed/i.test(m) ? t('wa.kindEmbed') : /whisper/i.test(m) ? t('wa.kindSTT') : /flux|sdxl|imagen/i.test(m) ? t('wa.kindImage') : t('wa.kindChat');\n            const on = prov && (prov.models || []).includes(m);\n            return `<tr><td class=\"td-mono td-strong\">${esc(m)}</td><td>${esc(kind)}</td>\n              <td>${on ? `<span class=\"badge ok\">✓ ${esc(t('common.enabled'))}</span>` : `<span class=\"badge idle\">${esc(t('common.disabled'))}</span>`}</td></tr>`;\n          }).join('')}</tbody>\n        </table></div>\n      </div>\n    </div>\n  </div>`;\n\n  const enable = main.querySelector('#waEnable');\n  if (enable) enable.onclick = async () => {\n    try { await api('/workers-ai', 'POST', { action: 'enable' }); toastDone(t('wa.enabled')); renderWorkersAI(main); await loadProviders(); renderChrome(); }\n    catch { toastErr(); }\n  };\n  const disable = main.querySelector('#waDisable');\n  if (disable) disable.onclick = async () => {\n    try { await api('/workers-ai', 'POST', { action: 'disable' }); toast(t('wa.disabled'), { type: 'info' }); renderWorkersAI(main); await loadProviders(); renderChrome(); }\n    catch { toastErr(); }\n  };\n  const test = main.querySelector('#waTest');\n  if (test) test.onclick = async () => {\n    test.classList.add('testing');\n    try {\n      const r = await api('/providers/' + prov.id + '/test', 'POST', { saveModels: false });\n      if (r.result.status === 'valid') toastDone(t('prov.testOk', { ms: r.result.latency }));\n      else toast(t('prov.testErr') + (r.result.error ? ' — ' + r.result.error : ''), { type: 'bad', icon: 'alert' });\n    } catch { toastErr(); }\n    finally { test.classList.remove('testing'); }\n  };\n  const refreshModels = main.querySelector('#waRefreshModels');\n  if (refreshModels) refreshModels.onclick = async () => {\n    try { await api('/workers-ai', 'POST', { action: 'refresh-models' }); toastDone(t('wa.modelsRefreshed')); renderWorkersAI(main); }\n    catch { toastErr(); }\n  };\n}\n\n/* ==================== SETTINGS ==================== */\nasync function renderSettings(main) {\n  if (!STATE.settings) { try { await loadSettings(); } catch { return; } }\n  const s = STATE.settings;\n  main.innerHTML = `\n  <div class=\"view\">\n    ${viewHead('settings', 'nav.settings', 'set.sub')}\n    <div class=\"settings-grid\">\n      <div class=\"set-card\">\n        <div class=\"set-head\"><span class=\"sh-ic\">${icon('palette',16)}</span>${esc(t('set.appearance'))}</div>\n        <div class=\"set-body\">\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\">${esc(t('set.theme'))}</div></div>\n            <div class=\"seg\" id=\"setTheme\">\n              <button data-v=\"dark\" class=\"${UI_PREFS.theme === 'dark' ? 'on' : ''}\">${esc(t('set.theme.d'))}</button>\n              <button data-v=\"light\" class=\"${UI_PREFS.theme === 'light' ? 'on' : ''}\">${esc(t('set.theme.l'))}</button>\n              <button data-v=\"auto\" class=\"${UI_PREFS.theme === 'auto' ? 'on' : ''}\">${esc(t('set.theme.a'))}</button>\n            </div>\n          </div>\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\">${esc(t('set.accent'))}</div></div>\n            <div class=\"swatches\">\n              ${ACCENTS.map(c => `<button class=\"swatch ${UI_PREFS.accent === c ? 'on' : ''}\" data-acc=\"${c}\" style=\"background:${c}\" title=\"${c}\"></button>`).join('')}\n              <label class=\"swatch sw-custom\" title=\"${esc(t('set.accent.custom'))}\">${icon('palette',12)}<input type=\"color\" id=\"setAccCustom\" value=\"${UI_PREFS.accent}\" style=\"position:absolute;inset:0;opacity:0;cursor:pointer\" /></label>\n            </div>\n          </div>\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\">${esc(t('set.zoom'))}</div></div>\n            <div class=\"input-range\" style=\"min-width:240px\">\n              <input type=\"range\" id=\"setZoom\" min=\"0.8\" max=\"1.3\" step=\"0.05\" value=\"${UI_PREFS.zoom}\" />\n              <output>${Math.round(UI_PREFS.zoom * 100)}%</output>\n            </div>\n          </div>\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\">${esc(t('set.motion'))}</div></div>\n            <div class=\"seg\" id=\"setMotion\">\n              <button data-v=\"1\" class=\"${UI_PREFS.motion ? 'on' : ''}\">${esc(t('set.motion.on'))}</button>\n              <button data-v=\"0\" class=\"${!UI_PREFS.motion ? 'on' : ''}\">${esc(t('set.motion.off'))}</button>\n            </div>\n          </div>\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\">${esc(t('set.language'))}</div></div>\n            <div class=\"seg\" id=\"setLang\">\n              <button data-v=\"fa\" class=\"${UI_PREFS.lang === 'fa' ? 'on' : ''}\">${esc(t('set.lang.fa'))}</button>\n              <button data-v=\"en\" class=\"${UI_PREFS.lang === 'en' ? 'on' : ''}\">${esc(t('set.lang.en'))}</button>\n            </div>\n          </div>\n        </div>\n      </div>\n\n      <div class=\"set-card\">\n        <div class=\"set-head\"><span class=\"sh-ic\">${icon('network',16)}</span>${esc(t('set.gateway'))}</div>\n        <div class=\"set-body\">\n          <div class=\"form-row\">\n            <div class=\"form-group\"><label class=\"field-label\">${esc(t('set.siteName'))}</label><input class=\"input\" id=\"gsName\" value=\"${esc(s.name || '')}\" /></div>\n            <div class=\"form-group\"><label class=\"field-label\">${esc(t('set.tagline'))}</label><input class=\"input\" id=\"gsTagline\" value=\"${esc(s.tagline || '')}\" /></div>\n          </div>\n          <div class=\"form-row3\">\n            <div class=\"form-group\"><label class=\"field-label\">${esc(t('set.retention'))}</label><input class=\"input mono\" type=\"number\" min=\"1\" max=\"365\" id=\"gsRet\" value=\"${s.logRetentionDays}\" dir=\"ltr\" /></div>\n            <div class=\"form-group\"><label class=\"field-label\">${esc(t('set.maxAttempts'))}</label><input class=\"input mono\" type=\"number\" min=\"1\" max=\"6\" id=\"gsAtt\" value=\"${s.maxAttempts}\" dir=\"ltr\" /></div>\n            <div class=\"form-group\"><label class=\"field-label\">${esc(t('set.timeout'))}</label><input class=\"input mono\" type=\"number\" min=\"5000\" max=\"600000\" id=\"gsTimeout\" value=\"${s.upstreamTimeoutMs}\" dir=\"ltr\" /></div>\n          </div>\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\">${esc(t('set.session'))}</div></div>\n            <input class=\"input mono\" type=\"number\" min=\"1\" max=\"720\" id=\"gsSession\" value=\"${s.sessionHours}\" style=\"width:100px\" dir=\"ltr\" />\n            <button class=\"btn primary\" id=\"gsSave\">${icon('save',14)} ${esc(t('actions.save'))}</button>\n          </div>\n        </div>\n      </div>\n\n      <div class=\"set-card\">\n        <div class=\"set-head\"><span class=\"sh-ic\">${icon('exchange',16)}</span>${esc(t('set.routing'))}</div>\n        <div class=\"set-body\">\n          <div class=\"sr-sub\" style=\"margin:-6px 0 4px\">${esc(t('set.routing.sub'))}</div>\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\">${esc(t('set.routingMode'))}</div><div class=\"sr-sub\">${esc(t('set.routingMode.sub'))}</div></div>\n            <div class=\"seg\" id=\"setRouting\">\n              <button data-v=\"smart\" class=\"${s.routingMode !== 'weighted' ? 'on' : ''}\">${esc(t('set.routing.smart'))}</button>\n              <button data-v=\"weighted\" class=\"${s.routingMode === 'weighted' ? 'on' : ''}\">${esc(t('set.routing.weighted'))}</button>\n            </div>\n          </div>\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\">${esc(t('set.cooldown'))}</div><div class=\"sr-sub\">${esc(t('set.cooldown.sub'))}</div></div>\n            <input class=\"input mono\" type=\"number\" min=\"1\" max=\"1440\" id=\"gsCooldown\" value=\"${s.cooldownMinutes ?? 1}\" style=\"width:100px\" dir=\"ltr\" />\n          </div>\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\">${esc(t('set.failThreshold'))}</div><div class=\"sr-sub\">${esc(t('set.failThreshold.sub'))}</div></div>\n            <input class=\"input mono\" type=\"number\" min=\"1\" max=\"20\" id=\"gsFail\" value=\"${s.failThreshold ?? 3}\" style=\"width:100px\" dir=\"ltr\" />\n          </div>\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\">${esc(t('set.autoTest'))}</div><div class=\"sr-sub\">${esc(t('set.autoTest.sub'))}</div></div>\n            <div style=\"display:flex;align-items:center;gap:8px\">\n              <input class=\"input mono\" type=\"number\" min=\"0\" max=\"168\" id=\"gsAutoTest\" value=\"${s.autoTestHours ?? 6}\" style=\"width:80px\" dir=\"ltr\" />\n              <span style=\"font-size:.72rem;color:var(--text3)\">${esc(t('common.hours'))}</span>\n            </div>\n          </div>\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\">${esc(t('set.smartRouting'))}</div><div class=\"sr-sub\">${esc(t('set.smartRouting.sub'))}</div></div>\n            <div class=\"seg\" id=\"setSmart\">\n              <button data-v=\"1\" class=\"${s.smartRouting !== false ? 'on' : ''}\">${esc(t('common.enabled'))}</button>\n              <button data-v=\"0\" class=\"${s.smartRouting === false ? 'on' : ''}\">${esc(t('common.disabled'))}</button>\n            </div>\n          </div>\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\">${esc(t('set.smartStrict'))}</div><div class=\"sr-sub\">${esc(t('set.smartStrict.sub'))}</div></div>\n            <div class=\"seg\" id=\"setStrict\">\n              <button data-v=\"1\" class=\"${s.smartRouteStrict === true ? 'on' : ''}\">${esc(t('set.strict.on'))}</button>\n              <button data-v=\"0\" class=\"${s.smartRouteStrict !== true ? 'on' : ''}\">${esc(t('set.strict.off'))}</button>\n            </div>\n          </div>\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\">${esc(t('set.healthCheckNow'))}</div><div class=\"sr-sub\">${esc(t('set.healthCheckNow.sub'))}</div></div>\n            <button class=\"btn\" id=\"gsHealthCheck\">${icon('zap',14)} ${esc(t('prov.testKeys'))}</button>\n          </div>\n          <div class=\"set-row\">\n            <button class=\"btn primary\" id=\"gsRoutingSave\" style=\"margin-inline-start:auto\">${icon('save',14)} ${esc(t('actions.save'))}</button>\n          </div>\n        </div>\n      </div>\n\n      <div class=\"set-card\">\n        <div class=\"set-head\"><span class=\"sh-ic\">${icon('globe',16)}</span>${esc(t('set.publicSite'))}</div>\n        <div class=\"set-body\">\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\">${esc(t('set.playground'))}</div><div class=\"sr-sub\">${esc(t('set.playground.sub'))}</div></div>\n            <div class=\"seg\" id=\"setPg\">\n              <button data-v=\"1\" class=\"${s.playgroundEnabled !== false ? 'on' : ''}\">${esc(t('common.enabled'))}</button>\n              <button data-v=\"0\" class=\"${s.playgroundEnabled === false ? 'on' : ''}\">${esc(t('common.disabled'))}</button>\n            </div>\n          </div>\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\">${esc(t('set.playgroundRpm'))}</div><div class=\"sr-sub\">${esc(t('set.playgroundRpm.sub'))}</div></div>\n            <input class=\"input mono\" type=\"number\" min=\"1\" max=\"60\" id=\"gsPgRpm\" value=\"${s.playgroundRpm ?? 6}\" style=\"width:100px\" dir=\"ltr\" />\n          </div>\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\">${esc(t('set.publicStatus'))}</div><div class=\"sr-sub\">${esc(t('set.publicStatus.sub'))}</div></div>\n            <div class=\"seg\" id=\"setStatus\">\n              <button data-v=\"1\" class=\"${s.publicStatus !== false ? 'on' : ''}\">${esc(t('common.enabled'))}</button>\n              <button data-v=\"0\" class=\"${s.publicStatus === false ? 'on' : ''}\">${esc(t('common.disabled'))}</button>\n            </div>\n          </div>\n          <div class=\"set-row\">\n            <button class=\"btn primary\" id=\"gsPublicSave\" style=\"margin-inline-start:auto\">${icon('save',14)} ${esc(t('actions.save'))}</button>\n          </div>\n        </div>\n      </div>\n\n      <div class=\"set-card\">\n        <div class=\"set-head\"><span class=\"sh-ic\">${icon('shield',16)}</span>${esc(t('set.security'))}</div>\n        <div class=\"set-body\">\n          ${STATE.passMode === 'env' ? `<div class=\"kr-note\">${icon('info',12)} ${esc(t('set.envPass'))}</div>` : `\n          <form id=\"passForm\">\n            <div class=\"form-row\">\n              <div class=\"form-group\"><label class=\"field-label\">${esc(t('set.passCurrent'))}</label><input class=\"input mono\" type=\"password\" id=\"pwCur\" dir=\"ltr\" autocomplete=\"current-password\" /></div>\n              <div class=\"form-group\"><label class=\"field-label\">${esc(t('set.passNew'))}</label><input class=\"input mono\" type=\"password\" id=\"pwNew\" dir=\"ltr\" autocomplete=\"new-password\" /></div>\n            </div>\n            <button class=\"btn primary\" type=\"submit\">${icon('lock',14)} ${esc(t('set.changePass'))}</button>\n          </form>`}\n        </div>\n      </div>\n\n      <div class=\"set-card\">\n        <div class=\"set-head\"><span class=\"sh-ic\">${icon('save',16)}</span>${esc(t('set.backup'))}</div>\n        <div class=\"set-body\">\n          <div class=\"sr-sub\" style=\"margin:-6px 0 4px\">${esc(t('set.backup.sub'))}</div>\n          <div class=\"set-row\">\n            <button class=\"btn\" id=\"setExport\">${icon('download',14)} ${esc(t('set.export'))}</button>\n            <button class=\"btn\" id=\"setImport\">${icon('upload',14)} ${esc(t('set.import'))}</button>\n            <input type=\"file\" id=\"setImportFile\" accept=\"application/json\" hidden />\n          </div>\n          <div class=\"divider\"></div>\n          <div class=\"sr-sub\" style=\"margin:-6px 0 4px\">${esc(t('set.apipad.sub'))}</div>\n          <div class=\"set-row\">\n            <button class=\"btn\" id=\"setImportApipad\">${icon('upload',14)} ${esc(t('set.importApipad'))}</button>\n            <input type=\"file\" id=\"setApipadFile\" accept=\".json,.env,.txt,application/json,text/plain\" hidden />\n            <button class=\"btn ghost\" id=\"setApipadPaste\">${icon('pencil',14)} ${esc(t('set.importApipad.paste'))}</button>\n          </div>\n          <div class=\"divider\"></div>\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\" style=\"color:var(--bad)\">${esc(t('set.resetLogs'))}</div></div>\n            <button class=\"btn danger\" id=\"setResetLogs\">${icon('trash',14)} ${esc(t('actions.delete'))}</button>\n          </div>\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\" style=\"color:var(--bad)\">${esc(t('set.resetUsage'))}</div></div>\n            <button class=\"btn danger\" id=\"setResetUsage\">${icon('refresh',14)} ${esc(t('actions.reset'))}</button>\n          </div>\n          <div class=\"set-row\">\n            <div class=\"sr-info\"><div class=\"sr-title\" style=\"color:var(--bad)\">${esc(t('set.resetAll'))}</div></div>\n            <button class=\"btn danger\" id=\"setResetAll\">${icon('alert',14)} ${esc(t('actions.reset'))}</button>\n          </div>\n        </div>\n      </div>\n\n      <div class=\"set-card\">\n        <div class=\"set-head\"><span class=\"sh-ic\">${icon('info',16)}</span>${esc(t('set.about'))}</div>\n        <div class=\"set-body\">\n          <div class=\"sr-sub\">${esc(t('set.about.body'))}</div>\n          <div class=\"sr-sub mono\">v${APP_VERSION} · Cloudflare Workers + D1</div>\n          <div class=\"divider\"></div>\n          <div class=\"kbd-row\">${esc(t('set.sc.palette'))} <span class=\"kbd\">Ctrl K</span></div>\n          <div class=\"kbd-row\">${esc(t('set.sc.sidebar'))} <span class=\"kbd\">Ctrl B</span></div>\n          <div class=\"kbd-row\">${esc(t('set.sc.views'))} <span class=\"kbd\">1 – 8</span></div>\n          <div class=\"kbd-row\">${esc(t('set.sc.close'))} <span class=\"kbd\">Esc</span></div>\n        </div>\n      </div>\n    </div>\n  </div>`;\n\n  /* interactions */\n  main.querySelectorAll('#setTheme button').forEach(b => b.onclick = () => { UI_PREFS.theme = b.dataset.v; savePrefs(); applyAppearance(); renderSettings(main); renderChrome(); });\n  main.querySelectorAll('#setMotion button').forEach(b => b.onclick = () => { UI_PREFS.motion = b.dataset.v === '1'; savePrefs(); applyAppearance(); renderSettings(main); });\n  main.querySelectorAll('#setLang button').forEach(b => b.onclick = () => { UI_PREFS.lang = b.dataset.v; savePrefs(); applyAppearance(); localizeStatic(); renderSettings(main); renderChrome(); });\n  main.querySelectorAll('[data-acc]').forEach(b => b.onclick = () => { UI_PREFS.accent = b.dataset.acc; savePrefs(); applyAppearance(); renderSettings(main); });\n  main.querySelector('#setAccCustom').oninput = e => { UI_PREFS.accent = e.target.value; savePrefs(); applyAppearance(); };\n  main.querySelector('#setZoom').oninput = e => { UI_PREFS.zoom = +e.target.value; savePrefs(); applyAppearance(); e.target.nextElementSibling.value = Math.round(UI_PREFS.zoom * 100) + '%'; };\n  main.querySelector('#gsSave').onclick = async () => {\n    try {\n      const j = await api('/settings', 'PUT', {\n        name: main.querySelector('#gsName').value, tagline: main.querySelector('#gsTagline').value,\n        logRetentionDays: +main.querySelector('#gsRet').value, maxAttempts: +main.querySelector('#gsAtt').value,\n        upstreamTimeoutMs: +main.querySelector('#gsTimeout').value, sessionHours: +main.querySelector('#gsSession').value,\n      });\n      STATE.settings = j.settings; STATE.site = j.settings;\n      toastDone(t('toast.saved')); renderChrome();\n    } catch { toastErr(); }\n  };\n  /* routing & resilience */\n  main.querySelectorAll('#setRouting button').forEach(b => b.onclick = () => {\n    main.querySelectorAll('#setRouting button').forEach(x => x.classList.remove('on'));\n    b.classList.add('on');\n  });\n  main.querySelectorAll('#setSmart button').forEach(b => b.onclick = () => {\n    main.querySelectorAll('#setSmart button').forEach(x => x.classList.remove('on'));\n    b.classList.add('on');\n  });\n  main.querySelectorAll('#setStrict button').forEach(b => b.onclick = () => {\n    main.querySelectorAll('#setStrict button').forEach(x => x.classList.remove('on'));\n    b.classList.add('on');\n  });\n  main.querySelector('#gsRoutingSave').onclick = async () => {\n    try {\n      const j = await api('/settings', 'PUT', {\n        routingMode: (main.querySelector('#setRouting button.on') || {}).dataset ? main.querySelector('#setRouting button.on').dataset.v : 'smart',\n        cooldownMinutes: +main.querySelector('#gsCooldown').value || 1,\n        failThreshold: +main.querySelector('#gsFail').value || 3,\n        autoTestHours: +main.querySelector('#gsAutoTest').value || 0,\n        smartRouting: (main.querySelector('#setSmart button.on') || { dataset: { v: '1' } }).dataset.v === '1',\n        smartRouteStrict: (main.querySelector('#setStrict button.on') || { dataset: { v: '0' } }).dataset.v === '1',\n      });\n      STATE.settings = j.settings;\n      toastDone(t('toast.saved'));\n    } catch { toastErr(); }\n  };\n  main.querySelector('#gsHealthCheck').onclick = async () => {\n    const el = toast(t('prov.testAllRun', { n: STATE.providers.length }), { type: 'info', icon: 'zap', timeout: 0 });\n    try {\n      await api('/health-check', 'POST', {});\n      el.remove();\n      toastDone(t('set.healthCheck.done'));\n      await loadProviders(); renderChrome();\n    } catch { el.remove(); toastErr(); }\n  };\n  /* public site */\n  main.querySelectorAll('#setPg button').forEach(b => b.onclick = () => {\n    main.querySelectorAll('#setPg button').forEach(x => x.classList.remove('on'));\n    b.classList.add('on');\n  });\n  main.querySelectorAll('#setStatus button').forEach(b => b.onclick = () => {\n    main.querySelectorAll('#setStatus button').forEach(x => x.classList.remove('on'));\n    b.classList.add('on');\n  });\n  main.querySelector('#gsPublicSave').onclick = async () => {\n    try {\n      const j = await api('/settings', 'PUT', {\n        playgroundEnabled: main.querySelector('#setPg button.on').dataset.v === '1',\n        playgroundRpm: +main.querySelector('#gsPgRpm').value || 6,\n        publicStatus: main.querySelector('#setStatus button.on').dataset.v === '1',\n      });\n      STATE.settings = j.settings;\n      toastDone(t('toast.saved'));\n    } catch { toastErr(); }\n  };\n  /* ApiPad import */\n  const importApipad = async (raw) => {\n    try {\n      const r = await api('/import-apipad', 'POST', { raw });\n      toastDone(t('set.apipad.done', { p: r.providers || 0, k: r.keys || 0 }));\n      await loadProviders(); renderChrome();\n      if (RT.view === 'providers') renderProvidersInner($('#main'));\n    } catch (e) {\n      const map = { empty_input: t('set.apipad.err.empty'), unrecognized_json: t('set.apipad.err.format'), no_keys_found: t('set.apipad.err.noKeys') };\n      toast(map[e.data && e.data.error] || t('set.apipad.err.format'), { type: 'bad', icon: 'alert' });\n    }\n  };\n  main.querySelector('#setImportApipad').onclick = () => main.querySelector('#setApipadFile').click();\n  main.querySelector('#setApipadFile').onchange = async e => {\n    const file = e.target.files[0];\n    if (!file) return;\n    if (!(await confirmDialog({ text: esc(t('set.apipad.confirm')), danger: false }))) { e.target.value = ''; return; }\n    await importApipad(await file.text());\n    e.target.value = '';\n  };\n  main.querySelector('#setApipadPaste').onclick = () => {\n    const html = `\n      <div class=\"modal-head\">\n        <span class=\"mh-ic\">${icon('upload',18)}</span>\n        <div><div class=\"modal-title\">${esc(t('set.importApipad.paste'))}</div><div class=\"modal-sub\">${esc(t('set.apipad.pasteHint'))}</div></div>\n        <button class=\"icon-btn modal-x\">${icon('x',14)}</button>\n      </div>\n      <div class=\"modal-body\">\n        <textarea class=\"input mono\" id=\"apipadRaw\" dir=\"ltr\" rows=\"12\" style=\"width:100%;font-size:.72rem;min-height:200px\" placeholder='{\"app\":\"apipad\",\"version\":2,\"providers\":[…]}'></textarea>\n      </div>\n      <div class=\"modal-acts\">\n        <button class=\"btn\" id=\"apCancel\">${icon('x',14)} ${esc(t('actions.cancel'))}</button>\n        <button class=\"btn primary\" id=\"apGo\">${icon('check',14)} ${esc(t('actions.import'))}</button>\n      </div>`;\n    const bd = openModal(html, true);\n    bd.querySelector('#apCancel').onclick = closeModal;\n    bd.querySelector('#apGo').onclick = async () => {\n      const raw = bd.querySelector('#apipadRaw').value.trim();\n      if (!raw) { toastErr(t('set.apipad.err.empty')); return; }\n      closeModal();\n      await importApipad(raw);\n    };\n  };\n  const pf = main.querySelector('#passForm');\n  if (pf) pf.onsubmit = async e => {\n    e.preventDefault();\n    try {\n      await api('/settings/change-password', 'POST', { current: pf.querySelector('#pwCur').value, next: pf.querySelector('#pwNew').value });\n      toastDone(t('set.passSaved')); pf.reset();\n    } catch (err) {\n      toastErr(err.data && err.data.error === 'wrong_current' ? t('set.passWrong') : err.data && err.data.error === 'too_short' ? t('set.passShort') : undefined);\n    }\n  };\n  main.querySelector('#setExport').onclick = exportBackup;\n  main.querySelector('#setImport').onclick = () => main.querySelector('#setImportFile').click();\n  main.querySelector('#setImportFile').onchange = async e => {\n    const file = e.target.files[0];\n    if (!file) return;\n    try {\n      const j = JSON.parse(await file.text());\n      if (!(await confirmDialog({ text: esc(t('set.confirmImport')), danger: true }))) return;\n      const r = await api('/import', 'POST', j);\n      toastDone(t('set.imported') + ' (' + r.providers + ' P / ' + r.keys + ' K)');\n      await loadProviders(); await loadKeys(); renderChrome(); setView('dashboard');\n    } catch { toastErr(t('set.importBad')); }\n  };\n  main.querySelector('#setResetLogs').onclick = async () => {\n    if (await confirmDialog({ text: esc(t('logs.confirmClear')), danger: true })) { try { await api('/reset', 'POST', { scope: 'logs' }); toastDone(t('set.reset.done')); } catch { toastErr(); } }\n  };\n  main.querySelector('#setResetUsage').onclick = async () => {\n    if (await confirmDialog({ text: esc(t('set.resetUsage')) + ' ?', danger: true })) { try { await api('/reset', 'POST', { scope: 'usage-only' }); toastDone(t('set.reset.done')); await loadKeys(); } catch { toastErr(); } }\n  };\n  main.querySelector('#setResetAll').onclick = async () => {\n    if (await confirmDialog({ text: esc(t('set.resetAll.confirm')), danger: true })) {\n      try { await api('/reset', 'POST', { scope: 'everything' }); toastDone(t('set.reset.done')); location.href = '/admin'; } catch { toastErr(); }\n    }\n  };\n}\n\n/* ==================== PALETTE ==================== */\nlet paletteState = { sel: 0, items: [] };\nfunction closePalette() { const b = $('.palette-backdrop'); if (b) b.remove(); $('#searchInput').value = ''; }\nfunction paletteActions() {\n  return [\n    { ic: 'layers', label: t('prov.new'), hint: 'N P', act: () => openProviderModal() },\n    { ic: 'keys', label: t('keys.new'), hint: 'N K', act: () => openKeyModal() },\n    { ic: 'zap', label: t('actions.testAll'), act: () => testAllProviders() },\n    { ic: 'download', label: t('set.export'), act: () => exportBackup() },\n    { ic: 'upload', label: t('set.import'), act: () => setView('settings') },\n    { ic: 'sun', label: t('set.theme.d') + '/' + t('set.theme.l'), act: () => { UI_PREFS.theme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'; savePrefs(); applyAppearance(); renderChrome(); } },\n    { ic: 'globe', label: UI_PREFS.lang === 'fa' ? 'English' : 'فارسی', act: () => { UI_PREFS.lang = UI_PREFS.lang === 'fa' ? 'en' : 'fa'; savePrefs(); applyAppearance(); localizeStatic(); renderChrome(); setView(RT.view); } },\n    { ic: 'off', label: t('act.logout'), act: async () => { try { await api('/logout', 'POST', {}); } catch {} location.href = '/admin'; } },\n  ];\n}\nfunction openPalette(prefill) {\n  $$('.palette-backdrop').forEach(b => b.remove());\n  const bd = document.createElement('div');\n  bd.className = 'palette-backdrop';\n  bd.innerHTML = `\n    <div class=\"palette\">\n      <div class=\"palette-input\">${icon('search',16)}<input id=\"palQ\" placeholder=\"${esc(t('palette.placeholder'))}\" /></div>\n      <div class=\"palette-list\" id=\"palList\"></div>\n    </div>`;\n  $('#paletteRoot').appendChild(bd);\n  const qEl = bd.querySelector('#palQ');\n  qEl.value = prefill || '';\n  const drawList = () => {\n    const q = qEl.value.trim().toLowerCase();\n    const acts = paletteActions().map(a => ({ type: 'action', ...a }));\n    const views = VIEWS.map(v => ({ type: 'view', ic: { dashboard:'dashboard', providers:'layers', models:'model', keys:'keys', logs:'list', usage:'chart', docs:'book', workersai:'sparkle', settings:'settings' }[v] || 'chart', label: t('nav.' + v), view: v }));\n    const provs = STATE.providers.map(p => ({ type: 'prov', ic: 'layers', label: t('nav.providers') + ' › ' + p.name, view: 'providers', id: p.id }));\n    const keys = STATE.keys.map(k => ({ type: 'key', ic: 'keys', label: t('nav.keys') + ' › ' + k.name, view: 'keys', id: k.id }));\n    let items = [...acts, ...views, ...provs, ...keys];\n    if (q) items = items.filter(it => it.label.toLowerCase().includes(q));\n    paletteState.items = items.slice(0, 30);\n    paletteState.sel = 0;\n    const listEl = bd.querySelector('#palList');\n    listEl.innerHTML = paletteState.items.length\n      ? paletteState.items.map((it, i) => `\n        <div class=\"pi ${i === 0 ? 'sel' : ''}\" data-i=\"${i}\">\n          <span class=\"pi-ic\">${icon(it.ic,13)}</span><b>${esc(it.label)}</b>\n          ${it.hint ? `<span class=\"pi-hint\">${esc(it.hint)}</span>` : ''}\n        </div>`).join('')\n      : `<div class=\"palette-empty\">${esc(t('palette.empty'))}</div>`;\n    listEl.querySelectorAll('.pi').forEach(el => {\n      el.onclick = () => runPalette(+el.dataset.i);\n      el.onpointerenter = () => { paletteState.sel = +el.dataset.i; updatePalSel(); };\n    });\n  };\n  const updatePalSel = () => {\n    bd.querySelectorAll('.pi').forEach((el, i) => el.classList.toggle('sel', i === paletteState.sel));\n  };\n  const runPalette = i => {\n    const it = paletteState.items[i];\n    if (!it) return;\n    closePalette();\n    if (it.type === 'action') it.act();\n    else {\n      setView(it.view);\n      if (it.id) setTimeout(() => {\n        const el = document.querySelector(`[data-id=\"${it.id}\"], [data-key=\"${it.id}\"]`);\n        if (el) { el.classList.remove('collapsed'); el.scrollIntoView({ behavior: 'smooth', block: 'center' }); }\n      }, 150);\n    }\n  };\n  qEl.oninput = drawList;\n  qEl.onkeydown = e => {\n    if (e.key === 'ArrowDown') { paletteState.sel = Math.min(paletteState.items.length - 1, paletteState.sel + 1); updatePalSel(); e.preventDefault(); }\n    else if (e.key === 'ArrowUp') { paletteState.sel = Math.max(0, paletteState.sel - 1); updatePalSel(); e.preventDefault(); }\n    else if (e.key === 'Enter') { runPalette(paletteState.sel); e.preventDefault(); }\n    else if (e.key === 'Escape') closePalette();\n  };\n  bd.onclick = e => { if (e.target === bd) closePalette(); };\n  drawList();\n  qEl.focus();\n}\n\n/* ==================== INIT ==================== */\nfunction bindChrome() {\n  $$('#nav .nav-item').forEach(b => b.onclick = () => setView(b.dataset.view));\n  $('#btnSidebar').onclick = toggleSidebar;\n  $('#btnTheme').onclick = () => { UI_PREFS.theme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'; savePrefs(); applyAppearance(); renderChrome(); };\n  $('#btnLang').onclick = () => { UI_PREFS.lang = UI_PREFS.lang === 'fa' ? 'en' : 'fa'; savePrefs(); applyAppearance(); localizeStatic(); renderChrome(); setView(RT.view); };\n  $('#btnLogout').onclick = async () => { try { await api('/logout', 'POST', {}); } catch {} location.href = '/admin'; };\n  $('#btnPalette').onclick = () => openPalette();\n  $('#btnBell').onclick = e => { e.stopPropagation(); renderBellMenu($('#btnBell')); };\n  $('#btnAdd').onclick = e => { e.stopPropagation(); renderAddMenu($('#btnAdd')); };\n  const searchInput = $('#searchInput');\n  /* typing in the topbar search opens the palette with the query; Ctrl+K also opens it */\n  searchInput.addEventListener('keydown', e => {\n    if (e.key === 'Enter' || searchInput.value.length > 0) { e.preventDefault(); openPalette(searchInput.value); }\n  });\n  searchInput.addEventListener('input', debounce(() => openPalette(searchInput.value), 350));\n  $('#authForm').onsubmit = handleAuthSubmit;\n\n  window.addEventListener('hashchange', () => {\n    const v = (location.hash || '').replace(/^#\\//, '');\n    if (STATE.authed && v && v !== RT.view) setView(v);\n  });\n\n  document.addEventListener('keydown', e => {\n    const k = e.key.toLowerCase();\n    if ((e.ctrlKey || e.metaKey) && k === 'k') { e.preventDefault(); openPalette($('#searchInput').value); return; }\n    if ((e.ctrlKey || e.metaKey) && k === 'b') { e.preventDefault(); toggleSidebar(); return; }\n    if ((e.ctrlKey || e.metaKey) && k === 'f') { e.preventDefault(); $('#searchInput').focus(); return; }\n    if ($('.palette-backdrop') && e.key === 'Escape') { closePalette(); return; }\n    if ($('.modal-backdrop') && e.key === 'Escape') { closeModal(); return; }\n    if ($('.ctxmenu') && e.key === 'Escape') { closeMenus(); return; }\n    if (e.target.matches('input,textarea,select')) return;\n    if (e.key >= '1' && e.key <= '8') {\n      const v = VIEWS[+e.key - 1];\n      if (v) setView(v);\n    }\n  });\n}\n\nasync function init() {\n  applyAppearance();\n  $('#authLogo').innerHTML = icon('logo');\n  bindChrome();\n  localizeStatic();\n  /* bootstrap state */\n  let st;\n  try {\n    st = await fetch('/api/admin/state', { credentials: 'same-origin' }).then(r => r.json());\n  } catch {\n    showAuth('login');\n    toast(t('login.err.generic'), { type: 'bad', icon: 'alert', timeout: 0 });\n    return;\n  }\n  if (!st || !st.ok) {\n    document.body.innerHTML = `<div style=\"display:grid;place-items:center;min-height:100vh;padding:20px\">\n      <div class=\"auth-card\" style=\"max-width:520px\">\n        <h2 style=\"margin-bottom:10px\">D1 binding missing</h2>\n        <p style=\"color:var(--text3);font-size:.85rem;line-height:2;direction:ltr;text-align:left\">${esc(st && st.message || 'DB binding not found.')}</p>\n      </div></div>`;\n    return;\n  }\n  STATE.site = st.site || STATE.site;\n  STATE.passMode = st.passMode || 'stored';\n  STATE.needSetup = !!st.needSetup;\n  renderChrome();\n  if (st.needSetup) { showAuth('setup'); return; }\n  try {\n    await api('/me');\n    STATE.authed = true;\n    await boot();\n  } catch {\n    showAuth('login');\n  }\n}\ndocument.addEventListener('DOMContentLoaded', init);\n\n})();",
  publicHtml: "<!doctype html>\n<html lang=\"fa\" dir=\"rtl\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"robots\" content=\"index,follow\">\n<meta name=\"description\" content=\"API Router — دروازهٔ یکپارچهٔ API مدل‌های زبانی؛ یک آدرس پایه و یک کلید برای همهٔ مدل‌ها؛ سازگار با OpenAI، Anthropic و Gemini.\">\n<title>API Router — دروازهٔ یکپارچهٔ API مدل‌های زبانی</title>\n<link rel=\"icon\" href=\"/_a/favicon.svg\">\n<link rel=\"preconnect\" href=\"/\">\n<style>\n@font-face{font-family:'Vazirmatn';src:url('/_a/vazirmatn.woff2') format('woff2-variations');font-weight:100 900;font-display:swap}\n@font-face{font-family:'JetBrains Mono';src:url('/_a/jetbrains.woff2') format('woff2-variations');font-weight:100 800;font-display:swap}\n</style>\n<link rel=\"stylesheet\" href=\"/_a/public.css\">\n</head>\n<body>\n<div class=\"noise\" aria-hidden=\"true\"></div>\n\n<header class=\"topbar\">\n  <div class=\"tb-inner\">\n    <a class=\"brand\" href=\"#/\">\n      <span class=\"brand-logo\" aria-hidden=\"true\">\n        <svg viewBox=\"0 0 64 64\" fill=\"none\"><defs><linearGradient id=\"lg\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"#6D4CFF\"/><stop offset=\"1\" stop-color=\"#22D3EE\"/></linearGradient></defs><rect x=\"2\" y=\"2\" width=\"60\" height=\"60\" rx=\"15\" fill=\"url(#lg)\"/><path fill=\"#fff\" fill-rule=\"evenodd\" d=\"M23 21.6 32.2 26.9v10.6L23 42.8l-9.2-5.3V26.9L23 21.6Zm0 3.7a6.7 6.7 0 1 0 0 13.4 6.7 6.7 0 0 0 0-13.4Z\"/><rect x=\"30\" y=\"29.4\" width=\"23\" height=\"5.2\" rx=\"2.6\" fill=\"#fff\"/><rect x=\"43.5\" y=\"34.6\" width=\"3.4\" height=\"8.2\" rx=\"1.7\" fill=\"#fff\"/><rect x=\"37.4\" y=\"34.6\" width=\"3.4\" height=\"5.6\" rx=\"1.7\" fill=\"#fff\"/><path fill=\"#fff\" d=\"m46.5 9.5 1.5 3.9 3.9 1.5-3.9 1.5-1.5 3.9-1.5-3.9-3.9-1.5 3.9-1.5 1.5-3.9Z\"/></svg>\n      </span>\n      <span class=\"brand-text\">API Router</span>\n    </a>\n    <nav class=\"nav\" id=\"nav\">\n      <a href=\"#/\" data-route=\"\" data-i18n=\"nav.home\">خانه</a>\n      <a href=\"#/models\" data-route=\"models\" data-i18n=\"nav.models\">مدل‌ها</a>\n      <a href=\"#/docs\" data-route=\"docs\" data-i18n=\"nav.docs\">مستندات</a>\n      <a href=\"#/tools\" data-route=\"tools\" data-i18n=\"nav.tools\">ابزارها</a>\n      <a href=\"https://github.com/Mohammad-amin-sabouhi/API-Router\" target=\"_blank\" rel=\"noopener\" style=\"color:var(--acc2)\" data-i18n=\"nav.github\">گیت‌هاب</a>\n    </nav>\n    <button class=\"lang-btn\" id=\"langBtn\" type=\"button\" title=\"English / فارسی\" aria-label=\"تغییر زبان / Switch language\">\n      <svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M3 12h18M12 3a15 15 0 0 1 0 18 15 15 0 0 1 0-18Z\"/></svg>\n      <span>EN</span>\n    </button>\n    <a class=\"btn primary small\" href=\"#/docs\" data-i18n=\"nav.start\">شروع سریع</a>\n  </div>\n</header>\n\n<main id=\"app\" class=\"app\"></main>\n\n<footer class=\"foot\">\n  <div class=\"foot-inner\">\n    <div class=\"foot-brand\">\n      <span class=\"mono\">API Router</span>\n      <span data-i18n=\"foot.tagline\">دروازهٔ یکپارچهٔ API مدل‌های زبانی — روی Cloudflare Workers یا سرور خودتان</span>\n    </div>\n    <nav class=\"foot-nav\">\n      <a href=\"#/models\" data-i18n=\"foot.models\">مدل‌ها</a>\n      <a href=\"#/docs\" data-i18n=\"foot.docs\">مستندات</a>\n      <a href=\"#/tools\" data-i18n=\"foot.tools\">ابزارها</a>\n      <a href=\"https://github.com/Mohammad-amin-sabouhi/API-Router\" target=\"_blank\" rel=\"noopener\" data-i18n=\"nav.github\">گیت‌هاب</a>\n      <a href=\"/healthz\" data-i18n=\"foot.status\">وضعیت سرویس</a>\n    </nav>\n    <div class=\"foot-meta mono\">open source · cloudflare workers · d1 · <span id=\"footVer\"></span></div>\n  </div>\n</footer>\n\n<button id=\"topBtn\" class=\"top-btn\" type=\"button\" aria-label=\"بازگشت به بالای صفحه\">\n  <svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"M12 19V5m0 0-6 6m6-6 6 6\"/></svg>\n</button>\n\n<script src=\"/_a/public.js\" defer></script>\n</body>\n</html>\n",
  publicCss: "/* ============ API Router public site — print/letterpress design system ============\n   Same aesthetic as the admin panel: aged paper + ink, offset hard shadows,\n   dotted rules, grain overlay, spot-color accent. Dark, premium, RTL-first. */\n\n*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}\n:root{\n  --paper:#131210; --paper2:#1a1916; --paper3:#211f1a;\n  --ink:#e7e1d2; --muted:#bdb5a5; --faint:#8b8475;\n  --line:#3a372f; --line2:#2a2721;\n  --acc:#6d5cff; --acc2:#22d3ee; --good:#34d399; --bad:#f87171; --warn:#fbbf24;\n  --grad:linear-gradient(135deg,#6d5cff,#22d3ee);\n  --shadow:6px 6px 0 rgba(231,225,210,.14);\n  --shadow-sm:3px 3px 0 rgba(231,225,210,.16);\n  --mono:'JetBrains Mono',ui-monospace,Consolas,monospace;\n  --sans:'Vazirmatn','Segoe UI',system-ui,sans-serif;\n}\nhtml{scroll-behavior:smooth}\nhtml,body{height:100%}\nbody{\n  font-family:var(--sans);background:var(--paper);color:var(--ink);\n  line-height:1.9;min-height:100vh;display:flex;flex-direction:column;\n  background-image:radial-gradient(circle at 18% 8%,rgba(109,92,255,.07),transparent 46%),\n                   radial-gradient(circle at 85% 92%,rgba(34,211,238,.05),transparent 42%);\n}\n.noise{position:fixed;inset:0;z-index:0;pointer-events:none;opacity:.5;mix-blend-mode:overlay;\n  background-image:url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='120' height='120'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.9' numOctaves='2'/%3E%3C/filter%3E%3Crect width='120' height='120' filter='url(%23n)' opacity='0.16'/%3E%3C/svg%3E\")}\n.mono{font-family:var(--mono)}\na{color:inherit;text-decoration:none}\nimg,svg{max-width:100%}\n::selection{background:var(--acc);color:#fff}\n\n/* ---------- topbar ---------- */\n.topbar{position:sticky;top:0;z-index:50;border-bottom:1.5px solid var(--line2);\n  background:rgba(19,18,16,.86);backdrop-filter:blur(10px)}\n.tb-inner{max-width:1180px;margin:0 auto;padding:12px 22px;display:flex;align-items:center;gap:20px}\n.brand{display:flex;align-items:center;gap:11px;flex:none}\n.brand-logo svg{width:34px;height:34px;display:block;filter:drop-shadow(2px 2px 0 rgba(0,0,0,.5))}\n.brand-text{font-weight:800;font-size:1.06rem;letter-spacing:.01em}\n.nav{display:flex;gap:4px;overflow-x:auto;scrollbar-width:none;flex:1;min-width:0}\n.nav::-webkit-scrollbar{display:none}\n.nav a{padding:7px 14px;border:1.5px solid transparent;color:var(--muted);font-weight:600;font-size:.9rem;white-space:nowrap;border-radius:2px;transition:color .15s,border-color .15s,background .15s}\n.nav a:hover{color:var(--ink)}\n.nav a.on{color:var(--ink);border-color:var(--line);background:var(--paper2);box-shadow:2px 2px 0 rgba(231,225,210,.1)}\n\n/* ---------- layout ---------- */\n.app{flex:1;width:100%;position:relative;z-index:1}\n.wrap{max-width:1180px;margin:0 auto;padding:34px 22px 60px}\n.section{max-width:1180px;margin:0 auto;padding:44px 22px}\n.sec-head{display:flex;align-items:baseline;gap:14px;flex-wrap:wrap;margin-bottom:26px}\n.sec-title{font-size:clamp(1.35rem,3.2vw,1.9rem);font-weight:800}\n.sec-title .hash{color:var(--acc);font-family:var(--mono)}\n.sec-sub{color:var(--faint);font-size:.88rem;width:100%}\n.rule{border:0;border-top:1.5px dashed var(--line);margin:0 0 6px}\n.dots{display:flex;gap:6px;align-items:center;margin-bottom:10px}\n.dots i{width:5px;height:5px;background:var(--faint);border-radius:50%}\n.dots i:nth-child(2){opacity:.6}.dots i:nth-child(3){opacity:.3}\n\n/* ---------- buttons ---------- */\n.btn{display:inline-flex;align-items:center;gap:9px;height:44px;padding:0 20px;border:1.5px solid var(--ink);\n  background:var(--paper2);color:var(--ink);font-family:inherit;font-weight:700;font-size:.9rem;cursor:pointer;\n  box-shadow:var(--shadow-sm);border-radius:2px;transition:transform .1s,box-shadow .1s,background .15s;\n  white-space:nowrap;max-width:100%}\n.btn svg{flex:none;width:16px;height:16px}\n.btn:hover{background:var(--paper3)}\n.btn:active{transform:translate(2px,2px);box-shadow:1px 1px 0 rgba(231,225,210,.16)}\n.btn.primary{background:var(--acc);border-color:var(--ink);color:#fff}\n.btn.primary:hover{background:#7d6bff}\n.btn.small{height:34px;padding:0 14px;font-size:.8rem;box-shadow:2px 2px 0 rgba(231,225,210,.14)}\n.btn.ghost{background:transparent;border-color:var(--line);color:var(--muted);box-shadow:none}\n.btn.ghost:hover{color:var(--ink);border-color:var(--ink)}\n\n/* ---------- cards ---------- */\n.card{border:1.5px solid var(--line);background:var(--paper2);box-shadow:var(--shadow);border-radius:3px;position:relative}\n.card.pad{padding:22px 24px}\n.card::after{content:\"\";position:absolute;inset:5px;border:1px dotted rgba(231,225,210,.14);pointer-events:none;border-radius:2px}\n.grid{display:grid;gap:18px}\n.g3{grid-template-columns:repeat(3,1fr)}\n.g4{grid-template-columns:repeat(4,1fr)}\n.g2{grid-template-columns:repeat(2,1fr)}\n\n/* ---------- hero ---------- */\n.hero{padding:64px 22px 30px;text-align:center;position:relative;overflow:hidden}\n.hero::before{content:\"\";position:absolute;inset:auto -20% -55% -20%;height:100%;pointer-events:none;\n  background:radial-gradient(ellipse at center,rgba(109,92,255,.16),transparent 65%)}\n.hero-kicker{display:inline-flex;align-items:center;gap:8px;border:1.5px solid var(--line);background:var(--paper2);\n  padding:6px 14px;font-size:.78rem;color:var(--muted);border-radius:99px;margin-bottom:22px}\n.hero-kicker .pulse{width:8px;height:8px;border-radius:50%;background:var(--good);animation:pulse 1.8s infinite}\n.hero-kicker.warn{border-color:rgba(251,191,36,.4)}\n.hero-kicker.warn .pulse{background:var(--warn)}\n.hero-kicker.bad{border-color:rgba(248,113,113,.4)}\n.hero-kicker.bad .pulse{background:var(--bad)}\n@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(52,211,153,.5)}70%{box-shadow:0 0 0 7px rgba(52,211,153,0)}100%{box-shadow:0 0 0 0 rgba(52,211,153,0)}}\n.hero h1{font-size:clamp(2.3rem,7vw,4.2rem);font-weight:900;line-height:1.25;letter-spacing:-.01em}\n.hero h1 .grad{background:var(--grad);-webkit-background-clip:text;background-clip:text;color:transparent}\n.hero-sub{max-width:640px;margin:16px auto 0;color:var(--muted);font-size:clamp(.92rem,2vw,1.05rem)}\n.hero-cta{display:flex;gap:14px;justify-content:center;flex-wrap:wrap;margin-top:30px}\n.hero-base{display:inline-flex;align-items:center;gap:10px;margin-top:26px;border:1.5px solid var(--line);\n  background:#0d0c0a;padding:9px 16px;border-radius:3px;direction:ltr;flex-wrap:wrap;max-width:100%}\n.hero-base .lbl{font-family:var(--sans);direction:rtl;color:var(--faint);font-size:.75rem;font-weight:700}\n.hero-base .url{font-family:var(--mono);font-size:.86rem;color:var(--acc2);font-weight:600;overflow-wrap:anywhere}\n.hero-base button{display:inline-flex;align-items:center;gap:5px;background:none;border:0;color:var(--faint);cursor:pointer;font-family:var(--mono);font-size:.8rem;padding:2px 4px;white-space:nowrap}\n.hero-base button:hover{color:var(--ink)}\n.hero-base button svg{width:13px;height:13px}\n.hero-base.docs-base{margin:6px 0 0}\n.hero-base.docs-base .lbl{font-family:var(--mono);color:var(--acc2);direction:ltr;font-size:.86rem;font-weight:600;overflow-wrap:anywhere}\n\n/* ---------- stats strip ---------- */\n.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-top:44px}\n.stat{border:1.5px solid var(--line);background:var(--paper2);padding:16px 18px;text-align:center;border-radius:3px;\n  box-shadow:3px 3px 0 rgba(231,225,210,.1);position:relative}\n.stat .v{font-family:var(--mono);font-size:clamp(1.3rem,3vw,1.8rem);font-weight:800;color:var(--ink)}\n.stat .l{color:var(--faint);font-size:.76rem;margin-top:2px}\n.stat::before{content:\"\";position:absolute;top:0;right:50%;transform:translateX(50%);width:34px;height:2px;background:var(--grad)}\n\n/* ---------- feature cards ---------- */\n.feat{padding:20px 20px 18px}\n.feat .ic{width:40px;height:40px;display:grid;place-items:center;border:1.5px solid var(--line);\n  background:var(--paper3);border-radius:3px;margin-bottom:14px;color:var(--acc2)}\n.feat h3{font-size:1rem;font-weight:800;margin-bottom:8px}\n.feat p{color:var(--muted);font-size:.84rem;line-height:1.9}\n.feat .ic svg{width:20px;height:20px}\n\n/* ---------- endpoint chips ---------- */\n.chips{display:flex;flex-wrap:wrap;gap:10px}\n.chip{display:inline-flex;align-items:center;gap:8px;border:1.5px solid var(--line);background:var(--paper2);\n  padding:7px 14px;border-radius:99px;font-size:.8rem;color:var(--muted)}\n.chip .m{font-family:var(--mono);color:var(--acc2);font-weight:700;direction:ltr}\n.chip .tag{font-size:.66rem;border:1px solid var(--line);padding:1px 8px;border-radius:99px;color:var(--faint)}\n\n/* ---------- leaderboard ---------- */\n.lb-head{display:flex;align-items:center;gap:16px;flex-wrap:wrap;justify-content:space-between;margin-bottom:20px}\n.lb-tabs{display:flex;gap:8px;flex-wrap:wrap}\n.lb-tab{border:1.5px solid var(--line);background:var(--paper2);color:var(--muted);padding:8px 18px;\n  font-family:inherit;font-weight:700;font-size:.85rem;cursor:pointer;border-radius:99px;transition:all .15s}\n.lb-tab:hover{color:var(--ink)}\n.lb-tab.on{background:var(--acc);border-color:var(--ink);color:#fff;box-shadow:2px 2px 0 rgba(0,0,0,.35)}\n.lb-tools{display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin-bottom:18px}\n.search{flex:1;min-width:220px;display:flex;align-items:center;gap:10px;border:1.5px solid var(--line);\n  background:var(--paper2);padding:0 14px;border-radius:3px}\n.search input{flex:1;background:none;border:0;outline:0;color:var(--ink);font-family:inherit;font-size:.88rem;height:42px}\n.search input::placeholder{color:var(--faint)}\n.search svg{width:15px;height:15px;color:var(--faint);flex:none}\n.lb-board{border:1.5px solid var(--line);background:var(--paper2);box-shadow:var(--shadow);border-radius:3px;overflow:hidden}\n.lb-row{display:grid;grid-template-columns:74px 1fr 170px 210px;align-items:center;gap:12px;\n  padding:14px 18px;border-bottom:1px dashed var(--line2)}\n.lb-row:last-child{border-bottom:0}\n.lb-row:hover{background:rgba(109,92,255,.045)}\n.lb-row.headrow{background:var(--paper3);padding:10px 18px;border-bottom:1.5px solid var(--line);font-size:.72rem;color:var(--faint);font-weight:700}\n.rank{font-family:var(--mono);font-weight:800;font-size:1rem;color:var(--muted);text-align:center}\n.rank .medal{display:inline-grid;place-items:center;width:34px;height:34px;border-radius:50%;font-size:.82rem;color:#fff;font-weight:800}\n.rank.m1 .medal{background:linear-gradient(135deg,#d4a017,#f5d76e);color:#3a2c00}\n.rank.m2 .medal{background:linear-gradient(135deg,#9aa4ad,#d3dce3);color:#22282e}\n.rank.m3 .medal{background:linear-gradient(135deg,#a5643c,#d2946a);color:#3a2110}\n.model-cell .name{font-weight:800;font-size:.95rem;direction:ltr;text-align:start;display:inline-block}\n.model-cell .org{color:var(--faint);font-size:.75rem;margin-top:1px}\n.avail{display:inline-flex;align-items:center;gap:6px;margin-top:6px;border:1px solid rgba(52,211,153,.4);\n  color:var(--good);background:rgba(52,211,153,.07);font-size:.68rem;padding:2px 10px;border-radius:99px;font-weight:700}\n.org-cell{font-size:.8rem;color:var(--muted)}\n.score-cell{display:flex;align-items:center;gap:12px}\n.score-bar{flex:1;height:9px;border:1px solid var(--line);background:var(--paper);border-radius:99px;overflow:hidden}\n.score-bar i{display:block;height:100%;background:var(--grad);border-radius:99px;width:0;transition:width .8s cubic-bezier(.22,1,.36,1)}\n.score-num{font-family:var(--mono);font-weight:800;font-size:.95rem;min-width:44px;text-align:left;direction:ltr}\n.lb-meta{display:flex;gap:16px;flex-wrap:wrap;align-items:center;color:var(--faint);font-size:.76rem;margin-top:16px}\n.lb-meta a{color:var(--acc2);border-bottom:1px dotted var(--acc2)}\n.lb-meta .sep{opacity:.4}\n.skeleton{padding:60px;text-align:center;color:var(--faint)}\n.skeleton .bar{height:12px;background:linear-gradient(90deg,var(--paper3),var(--paper2),var(--paper3));\n  background-size:200% 100%;animation:shimmer 1.4s infinite;border-radius:2px;margin:10px auto;max-width:420px}\n@keyframes shimmer{0%{background-position:200% 0}100%{background-position:-200% 0}}\n\n/* ---------- docs ---------- */\n.docs-layout{display:grid;grid-template-columns:240px 1fr;gap:28px;align-items:start}\n.docs-toc{position:sticky;top:80px;border:1.5px solid var(--line);background:var(--paper2);border-radius:3px;padding:14px;box-shadow:var(--shadow-sm)}\n.docs-toc a{display:block;padding:7px 12px;color:var(--muted);font-size:.82rem;font-weight:600;border-inline-start:2px solid transparent;border-radius:1px}\n.docs-toc a:hover,.docs-toc a.on{color:var(--ink);border-inline-start-color:var(--acc);background:rgba(109,92,255,.06)}\n.docs-body{min-width:0}\n.doc-sec{margin-bottom:44px;scroll-margin-top:84px}\n.doc-sec h2{font-size:1.25rem;font-weight:800;margin-bottom:6px;display:flex;align-items:center;gap:10px}\n.doc-sec h2 .n{font-family:var(--mono);color:var(--acc);font-size:.9rem}\n.doc-sec h3{font-size:1rem;font-weight:800;margin:22px 0 10px}\n.doc-sec p{color:var(--muted);font-size:.9rem;margin-bottom:12px}\n.doc-sec ul,.doc-sec ol{color:var(--muted);font-size:.88rem;padding-inline-start:22px;margin:10px 0}\n.doc-sec li{margin:4px 0}\n.doc-sec code,.inline-code{font-family:var(--mono);direction:ltr;unicode-bidi:embed;color:var(--acc2);\n  background:rgba(34,211,238,.07);border:1px solid rgba(34,211,238,.18);padding:1px 7px;border-radius:3px;font-size:.83em}\n.codewrap{border:1.5px solid var(--line);background:#0d0c0a;border-radius:3px;overflow:hidden;margin:14px 0;box-shadow:var(--shadow-sm)}\n.codetabs{display:flex;border-bottom:1.5px solid var(--line);background:var(--paper2);overflow-x:auto;scrollbar-width:none}\n.codetabs::-webkit-scrollbar{display:none}\n.codetabs button{background:none;border:0;border-inline-end:1.5px solid var(--line2);color:var(--faint);font-family:var(--mono);\n  font-size:.74rem;padding:9px 16px;cursor:pointer;white-space:nowrap;font-weight:700}\n.codetabs button.on{color:var(--ink);background:#0d0c0a;box-shadow:inset 0 -2px 0 var(--acc)}\n.codebox{position:relative}\n.codebox pre{direction:ltr;text-align:left;padding:16px 52px 16px 18px;overflow-x:auto;font-family:var(--mono);\n  font-size:.78rem;line-height:1.85;color:#d8d2c2;white-space:pre;scrollbar-width:thin}\n.copy-btn{position:absolute;top:10px;right:10px;border:1px solid var(--line);background:var(--paper2);color:var(--faint);\n  font-family:var(--mono);font-size:.68rem;padding:4px 10px;cursor:pointer;border-radius:2px;z-index:2;\n  display:inline-flex;align-items:center;gap:5px}\n.copy-btn svg{width:12px;height:12px}\n.copy-btn:hover{color:var(--ink);border-color:var(--ink)}\n.copy-btn.done{color:var(--good);border-color:var(--good)}\n.tbl{width:100%;border:1.5px solid var(--line);border-collapse:collapse;font-size:.82rem;background:var(--paper2)}\n.tbl th{background:var(--paper3);color:var(--muted);font-size:.72rem;text-align:start;padding:10px 14px;border-bottom:1.5px solid var(--line)}\n.tbl td{padding:10px 14px;border-bottom:1px dashed var(--line2);color:var(--muted)}\n.tbl tr:last-child td{border-bottom:0}\n.tbl td b{color:var(--ink)}\n.tbl-scroll{overflow-x:auto;border-radius:3px;box-shadow:var(--shadow-sm)}\n.keybox{display:flex;gap:10px;align-items:center;border:1.5px solid var(--line);background:var(--paper2);\n  padding:10px 14px;border-radius:3px;margin:14px 0;flex-wrap:wrap}\n.keybox label{font-size:.8rem;color:var(--muted);font-weight:700}\n.keybox input{flex:1;min-width:200px;background:#0d0c0a;border:1.5px solid var(--line);color:var(--acc2);\n  font-family:var(--mono);font-size:.8rem;padding:8px 12px;border-radius:2px;direction:ltr;text-align:left;outline:0}\n.keybox input:focus{border-color:var(--acc)}\n.callout{border:1.5px solid rgba(109,92,255,.45);background:rgba(109,92,255,.07);padding:14px 18px;border-radius:3px;\n  font-size:.84rem;color:var(--muted);margin:14px 0}\n.callout b{color:var(--ink)}\n.callout .t{display:inline-block;font-family:var(--mono);color:var(--acc);font-size:.72rem;font-weight:800;margin-bottom:4px}\n\n/* ---------- tools ---------- */\n.tool-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:18px}\n.tool{padding:20px;display:flex;flex-direction:column;gap:0}\n.tool-top{display:flex;align-items:center;gap:12px;margin-bottom:10px}\n.tool-logo{width:42px;height:42px;flex:none;display:grid;place-items:center;border:1.5px solid var(--line);\n  background:var(--paper3);border-radius:3px;font-weight:900;font-size:1.05rem;font-family:var(--mono)}\n.tool h3{font-size:1rem;font-weight:800}\n.tool .vendor{color:var(--faint);font-size:.74rem}\n.tool p{color:var(--muted);font-size:.8rem;line-height:1.85;flex:1}\n.tool .badges{display:flex;gap:6px;flex-wrap:wrap;margin:10px 0}\n.badge{font-size:.66rem;font-weight:700;border:1px solid var(--line);color:var(--muted);padding:2px 10px;border-radius:99px}\n.badge.cli{color:var(--acc2);border-color:rgba(34,211,238,.35)}\n.badge.ide{color:var(--warn);border-color:rgba(251,191,36,.35)}\n.badge.ext{color:var(--good);border-color:rgba(52,211,153,.35)}\n.badge.app{color:#f0abfc;border-color:rgba(240,171,252,.35)}\n.tool .install{display:flex;align-items:center;gap:8px;border:1px solid var(--line);background:#0d0c0a;\n  padding:8px 10px;border-radius:2px;margin:8px 0}\n.tool .install code{flex:1;font-family:var(--mono);font-size:.7rem;color:#d8d2c2;direction:ltr;text-align:left;overflow-x:auto;white-space:nowrap;scrollbar-width:none}\n.tool .install button{background:none;border:0;color:var(--faint);cursor:pointer;font-family:var(--mono);font-size:.68rem;padding:2px 6px}\n.tool .install button:hover{color:var(--ink)}\n.tool-acts{display:flex;gap:8px;margin-top:8px}\n.tool-acts .btn{flex:1;justify-content:center}\n.cfg-toggle{background:none;border:0;color:var(--acc);font-family:inherit;font-size:.76rem;font-weight:700;cursor:pointer;padding:6px 0;text-align:start}\n.cfg-toggle:hover{text-decoration:underline}\n.cfg{display:none;border:1px dashed var(--line);background:#0d0c0a;border-radius:2px;padding:10px 12px;margin-top:6px}\n.cfg.open{display:block}\n.cfg pre{direction:ltr;text-align:left;font-family:var(--mono);font-size:.68rem;color:#d8d2c2;overflow-x:auto;line-height:1.8}\n\n/* ---------- models page ---------- */\n.fam{margin-bottom:26px}\n.fam-head{display:flex;align-items:center;gap:12px;margin-bottom:14px}\n.fam-head .fam-name{font-weight:800;font-size:1rem}\n.fam-head .fam-count{color:var(--faint);font-size:.74rem;font-family:var(--mono)}\n.model-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:12px}\n.model-item{border:1.5px solid var(--line);background:var(--paper2);padding:12px 14px;border-radius:3px;\n  direction:ltr;text-align:left;font-family:var(--mono);font-size:.8rem;font-weight:700;color:var(--ink);\n  box-shadow:2px 2px 0 rgba(231,225,210,.08);transition:transform .12s,border-color .12s}\n.model-item:hover{transform:translateY(-2px);border-color:var(--acc)}\n.model-item .m-acc{color:var(--acc2)}\n\n/* ---------- footer ---------- */\n.foot{border-top:1.5px solid var(--line2);background:rgba(19,18,16,.9);position:relative;z-index:1}\n.foot-inner{max-width:1180px;margin:0 auto;padding:30px 22px;display:flex;justify-content:space-between;gap:20px;flex-wrap:wrap;align-items:center}\n.foot-brand{display:flex;flex-direction:column;gap:4px}\n.foot-brand .mono{font-weight:800}\n.foot-brand span:last-child{color:var(--faint);font-size:.76rem}\n.foot-nav{display:flex;gap:18px;flex-wrap:wrap}\n.foot-nav a{color:var(--muted);font-size:.8rem;font-weight:600}\n.foot-nav a:hover{color:var(--ink)}\n.foot-meta{color:var(--faint);font-size:.68rem}\n\n/* ---------- misc ---------- */\n.fade-in{animation:fadeIn .4s ease both}\n@keyframes fadeIn{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}\n.empty{padding:50px 20px;text-align:center;color:var(--faint)}\n\n/* ---------- responsive ---------- */\n@media (max-width:960px){\n  .tool-grid{grid-template-columns:repeat(2,1fr)}\n  .docs-layout{grid-template-columns:1fr}\n  .docs-toc{position:static;display:flex;overflow-x:auto;gap:2px}\n  .docs-toc a{white-space:nowrap;border-inline-start:0;border-bottom:2px solid transparent}\n  .docs-toc a.on{border-bottom-color:var(--acc)}\n  .g3,.g4{grid-template-columns:repeat(2,1fr)}\n}\n@media (max-width:640px){\n  .tb-inner{padding:10px 14px;gap:10px}\n  .brand-text{font-size:.95rem}\n  .nav a{padding:6px 10px;font-size:.82rem}\n  .wrap,.section{padding:24px 14px 44px}\n  .hero{padding:44px 14px 20px}\n  .stats{grid-template-columns:repeat(2,1fr)}\n  .g3,.g4,.g2,.tool-grid{grid-template-columns:1fr}\n  .lb-row{grid-template-columns:44px 1fr 90px;gap:8px}\n  .lb-row .org-cell{display:none}\n  .score-cell{display:none}\n  .lb-row.headrow{display:none}\n  .lb-row .model-cell .org{display:block}\n  .hero-base{max-width:100%}\n  .repo-card{max-width:100%;padding:10px 12px}\n  .repo-card span{overflow-wrap:anywhere}\n  .lang-btn span{font-size:.72rem}\n}\n/* the old playground UI is gone; its styles were removed with it */\n\n/* ============ v2: live status board ============ */\n.status-board{border:1.5px solid var(--line);background:var(--paper2);box-shadow:var(--shadow);border-radius:14px;padding:6px 16px}\n.stt-row{display:flex;align-items:center;gap:12px;padding:12px 2px;border-bottom:1px dotted var(--line)}\n.stt-row:last-child{border-bottom:none}\n.stt-dot-big{width:10px;height:10px;border-radius:50%;flex:none;border:1.5px solid rgba(0,0,0,.4)}\n.stt-ok{background:var(--good)}\n.stt-deg{background:var(--warn)}\n.stt-down{background:var(--bad)}\n.stt-unk{background:var(--faint)}\n.stt-name{font-weight:700;font-size:.88rem;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n.stt-free{font-size:.6rem;color:var(--good);border:1.5px solid var(--good);border-radius:999px;padding:1px 8px;margin-inline-start:6px;vertical-align:middle}\n.stt-meta{color:var(--faint);font-size:.72rem;white-space:nowrap}\n.stt-lat{font-family:var(--mono);font-size:.76rem;color:var(--muted);min-width:64px;text-align:left}\n.stt-state{font-size:.74rem;font-weight:800;min-width:72px;text-align:center;border-radius:999px;padding:2px 10px;border:1.5px solid}\n.stt-state.stt-ok{color:var(--good);border-color:var(--good)}\n.stt-state.stt-deg{color:var(--warn);border-color:var(--warn)}\n.stt-state.stt-down{color:var(--bad);border-color:var(--bad)}\n.stt-state.stt-unk{color:var(--faint);border-color:var(--line)}\n@media (max-width:640px){\n  .stt-meta{display:none}\n  .stt-lat{min-width:48px}\n}\n\n/* free badge on model cards */\n.m-free{font-size:.58rem;color:var(--good);border:1.5px solid var(--good);border-radius:999px;padding:0 7px;margin-inline-start:6px;vertical-align:middle;white-space:nowrap}\n\n/* ============ v2.1: guide steps + build-yourself + capability taxonomy ============ */\n/* how-it-works steps */\n.steps{display:grid;grid-template-columns:repeat(4,1fr);gap:18px}\n.step{border:1.5px solid var(--line);background:var(--paper2);padding:20px;box-shadow:var(--shadow);border-radius:3px;position:relative}\n.step::after{content:\"\";position:absolute;inset:5px;border:1px dotted rgba(231,225,210,.12);pointer-events:none;border-radius:2px}\n.step .n{font-family:var(--mono);font-weight:800;font-size:1.4rem;color:var(--acc);opacity:.9}\n.step h3{font-size:.98rem;font-weight:800;margin:10px 0 8px}\n.step p{color:var(--muted);font-size:.82rem;line-height:1.85}\n.step .snip{margin-top:12px;border:1px dashed var(--line);background:#0d0c0a;border-radius:2px;padding:8px 10px;font-family:var(--mono);font-size:.66rem;color:#d8d2c2;direction:ltr;text-align:left;overflow-x:auto;white-space:nowrap}\n@media (max-width:960px){.steps{grid-template-columns:repeat(2,1fr)}}\n@media (max-width:640px){.steps{grid-template-columns:1fr}}\n\n/* build-your-own platform (github) section */\n.gh-btn{background:#0d0c0a}\n.build{border:1.5px solid var(--line);background:linear-gradient(180deg,var(--paper2),var(--paper3));box-shadow:var(--shadow);border-radius:3px;padding:38px;position:relative;overflow:hidden}\n.build::before{content:\"\";position:absolute;inset:auto -10% -70% -10%;height:85%;pointer-events:none;background:radial-gradient(ellipse at center,rgba(34,211,238,.1),transparent 60%)}\n.build .kicker{display:inline-block;color:var(--acc2);border:1.5px solid rgba(34,211,238,.35);border-radius:99px;padding:3px 12px;font-size:.68rem;font-weight:700;margin-bottom:14px}\n.build h2{font-size:clamp(1.5rem,4vw,2.2rem);font-weight:900;line-height:1.35}\n.build-sub{color:var(--muted);font-size:.92rem;max-width:56ch;margin-top:12px}\n.build-cta{display:flex;gap:12px;flex-wrap:wrap;margin-top:22px}\n.build-cta .btn svg{width:17px;height:17px}\n.build-grid{display:grid;grid-template-columns:1.25fr 1fr;gap:30px;align-items:start;position:relative;z-index:1}\n.build-side{display:flex;flex-direction:column;gap:12px}\n.bstep{display:flex;gap:14px;align-items:flex-start;border:1.5px solid var(--line);background:var(--paper2);border-radius:3px;padding:14px 16px;box-shadow:2px 2px 0 rgba(231,225,210,.08)}\n.bstep .bnum{flex:none;width:30px;height:30px;display:grid;place-items:center;border:1.5px solid var(--acc);color:var(--acc);border-radius:50%;font-weight:800;font-size:.8rem}\n.bstep b{display:block;font-size:.85rem;margin-bottom:3px}\n.bstep span{color:var(--muted);font-size:.76rem;line-height:1.8}\n.repo-card{display:inline-flex;align-items:center;gap:10px;margin-top:18px;border:1.5px solid var(--line);background:#0d0c0a;border-radius:3px;padding:10px 16px;font-size:.8rem;color:var(--acc2);cursor:pointer;direction:ltr;box-shadow:2px 2px 0 rgba(231,225,210,.1)}\n.repo-card:hover{border-color:var(--ink)}\n.repo-card svg{width:16px;height:16px;flex:none}\n.repo-card span{flex:1}\n.doc-sec .repo-card{margin:10px 0 4px}\n@media (max-width:960px){.build-grid{grid-template-columns:1fr}}\n@media (max-width:640px){.build{padding:22px}}\n\n/* capability chips + badges */\n.capchips{display:flex;gap:8px;flex-wrap:wrap}\n.capchip{border:1.5px solid var(--line);background:var(--paper2);padding:7px 14px;border-radius:99px;font-size:.78rem;color:var(--muted);cursor:pointer;font-family:inherit;font-weight:700;transition:all .15s}\n.capchip:hover{color:var(--ink)}\n.capchip .c{font-family:var(--mono);color:var(--acc2);margin-inline-start:7px;font-size:.68rem}\n.capchip.on{background:var(--acc);color:#fff;border-color:var(--ink);box-shadow:2px 2px 0 rgba(0,0,0,.35)}\n.capchip.on .c{color:#fff}\n.capb{font-style:normal;font-size:.58rem;border:1px solid var(--line);padding:1px 7px;border-radius:99px;font-weight:700;white-space:nowrap;color:var(--muted)}\n.c-vision{color:var(--acc2);border-color:rgba(34,211,238,.4)}\n.c-reasoning{color:#c4b5fd;border-color:rgba(196,181,253,.4)}\n.c-code{color:var(--warn);border-color:rgba(251,191,36,.4)}\n.c-websearch{color:var(--good);border-color:rgba(52,211,153,.4)}\n.c-audiochat{color:#f0abfc;border-color:rgba(240,171,252,.4)}\n.c-imagegen{color:#fda4af;border-color:rgba(253,164,175,.4)}\n.c-video{color:#fda4af;border-color:rgba(253,164,175,.4)}\n.c-moderation{color:var(--bad);border-color:rgba(248,113,113,.4)}\n.fam-ic .capb{font-size:.62rem;padding:2px 10px}\n/* model cards with capability badges */\n.model-item{display:flex;flex-direction:column;gap:8px;padding:12px 14px}\n.model-item .m-name{direction:ltr;text-align:left;font-family:var(--mono);font-size:.78rem;font-weight:700;color:var(--ink);word-break:break-all}\n.model-item .caps{display:inline-flex;gap:4px;flex-wrap:wrap}\n.model-item .m-price{direction:ltr;text-align:left;font-family:var(--mono);font-size:.66rem;color:var(--faint);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.model-item .m-price b{color:var(--muted);font-weight:700}\n.model-item .m-price i{font-style:normal;opacity:.7}\n\n/* ============ v2.2: bilingual UI + extras ============ */\n/* language switch button (topbar) */\n.lang-btn{display:inline-flex;align-items:center;gap:6px;flex:none;height:34px;padding:0 12px;border:1.5px solid var(--line);\n  background:var(--paper2);color:var(--muted);font-family:var(--mono);font-size:.76rem;font-weight:700;cursor:pointer;\n  border-radius:2px;box-shadow:2px 2px 0 rgba(231,225,210,.12);transition:color .15s,border-color .15s}\n.lang-btn:hover{color:var(--ink);border-color:var(--ink)}\n.lang-btn svg{width:14px;height:14px}\n.lang-btn span{font-family:inherit}\n\n/* back-to-top button */\n.top-btn{position:fixed;bottom:22px;inset-inline-end:22px;z-index:60;width:42px;height:42px;display:grid;place-items:center;\n  border:1.5px solid var(--ink);background:var(--paper2);color:var(--ink);cursor:pointer;border-radius:3px;\n  box-shadow:3px 3px 0 rgba(231,225,210,.16);opacity:0;pointer-events:none;transform:translateY(8px);\n  transition:opacity .2s,transform .2s}\n.top-btn.show{opacity:1;pointer-events:auto;transform:none}\n.top-btn:hover{background:var(--paper3)}\n.top-btn svg{width:18px;height:18px}\n\n/* status board footer (auto-refresh note + health link) */\n.st-foot{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-top:14px}\n.st-auto{display:inline-flex;align-items:center;gap:7px;color:var(--faint);font-size:.74rem}\n.st-auto svg{width:13px;height:13px}\n\n/* price note on the models page */\n.price-note{color:var(--faint);font-size:.74rem;margin:-6px 0 16px}\n",
  publicJs: "(function(){\n/* ============ API Router public site — bilingual (fa/en) hash-router SPA ============ */\n(function () {\n  'use strict';\n\n  const $ = (s, el) => (el || document).querySelector(s);\n  const $$ = (s, el) => Array.from((el || document).querySelectorAll(s));\n  const ORIGIN = location.origin;\n  const V1 = ORIGIN + '/v1';\n  const esc = s => String(s == null ? '' : s).replace(/[&<>\"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '\"': '&quot;', \"'\": '&#39;' }[c]));\n  const store = {\n    get: k => { try { return localStorage.getItem('ar.' + k) || ''; } catch { return ''; } },\n    set: (k, v) => { try { localStorage.setItem('ar.' + k, v); } catch { } },\n  };\n\n  /* ================= i18n ================= */\n  let LANG = store.get('lang') === 'en' ? 'en' : 'fa';\n  const T = {\n    /* chrome */\n    'nav.home': ['خانه', 'Home'],\n    'nav.models': ['مدل‌ها', 'Models'],\n    'nav.docs': ['مستندات', 'Docs'],\n    'nav.tools': ['ابزارها', 'Tools'],\n    'nav.github': ['گیت‌هاب', 'GitHub'],\n    'nav.start': ['شروع سریع', 'Quick start'],\n    'foot.tagline': ['دروازهٔ یکپارچهٔ API مدل‌های زبانی — روی Cloudflare Workers یا سرور خودتان', 'Unified API gateway for AI models — on Cloudflare Workers or your own server'],\n    'foot.status': ['وضعیت سرویس', 'Service status'],\n    'foot.models': ['مدل‌ها', 'Models'],\n    'foot.docs': ['مستندات', 'Docs'],\n    'foot.tools': ['ابزارها', 'Tools'],\n    'ui.copy': ['کپی', 'Copy'],\n    'ui.copied': ['✓ کپی شد', '✓ Copied'],\n    'ui.clickCopy': ['کلیک = کپی', 'Click to copy'],\n    'lang.switch': ['تغییر زبان به انگلیسی', 'Switch language to Persian'],\n    'top.back': ['بازگشت به بالای صفحه', 'Back to top'],\n\n    /* titles */\n    'title.home': ['دروازهٔ یکپارچهٔ API مدل‌های زبانی', 'Unified API gateway for AI models'],\n    'title.models': ['مدل‌های موجود', 'Available models'],\n    'title.docs': ['مستندات', 'Documentation'],\n    'title.tools': ['ابزارها و دستیارهای کدنویسی', 'Coding tools & agents'],\n\n    /* hero */\n    'hero.kicker.live': ['دروازهٔ فعال', 'Gateway live'],\n    'hero.kicker.ok': ['دروازهٔ فعال — همهٔ سرویس‌ها آنلاین', 'Gateway live — all channels online'],\n    'hero.kicker.warn': ['دروازهٔ فعال — برخی کانال‌ها نامطمئن‌اند', 'Gateway live — some channels degraded'],\n    'hero.kicker.bad': ['دروازهٔ فعال — برخی کانال‌ها قطع‌اند', 'Gateway live — some channels down'],\n    'hero.title.rest': ['همه مدل‌های هوش مصنوعی', 'every AI model'],\n    'hero.title.first': ['یک کلید،', 'One key,'],\n    'hero.sub': ['API Router دروازه‌ای است میان اپلیکیشن شما و ده‌ها سرویس هوش مصنوعی: به‌جای جمع‌کردن چند کلید از چند سرویس مختلف، یک آدرس پایه و یک کلید می‌گیرید و هر مدلی را با فرمت استاندارد OpenAI یا Anthropic یا Gemini فرا می‌خوانید. مسیریاب خودش بهترین کانال سالم را برمی‌گزیند، کلیدها را می‌چرخاند و اگر کانالی خطا بدهد، بی‌وقفه سراغ کانال بعدی می‌رود.',\n      'API Router sits between your app and dozens of AI services: instead of collecting keys from many providers you get one base URL and one key, then call any model in standard OpenAI, Anthropic or Gemini format. The router picks the best healthy channel, rotates keys, and fails over to the next channel without a pause.'],\n    'hero.cta.docs': ['شروع سریع', 'Quick start'],\n    'hero.cta.github': ['سورس پروژه', 'View source'],\n    'hero.base.label': ['آدرس پایه', 'Base URL'],\n    'stat.models': ['مدل فعال', 'Live models'],\n    'stat.requests': ['درخواست پردازش‌شده', 'Requests served'],\n    'stat.providers': ['کانال بالادست', 'Upstream channels'],\n    'stat.tokens': ['توکن مدیریت‌شده', 'Tokens routed'],\n\n    /* home — how it works */\n    'home.how.title': ['چطور کار می‌کند؟', 'How it works'],\n    'home.how.sub': ['چهار قدم ساده — از صفر تا نخستین پاسخ، کمتر از یک دقیقه', 'Four simple steps — from zero to your first response in under a minute'],\n    'step.1.t': ['کلید بگیرید', 'Get a key'],\n    'step.1.p': ['کلید دسترسی <span class=\"mono\" style=\"color:var(--acc2)\">sk-gp-…</span> را از مدیر همین سرویس بگیرید. هر کلید می‌تواند سهمیه و فهرست مدل‌های مخصوص خودش را داشته باشد.', 'Get an <span class=\"mono\" style=\"color:var(--acc2)\">sk-gp-…</span> key from this deployment\\'s admin. Each key can carry its own quota and model allow-list.'],\n    'step.2.t': ['آدرس پایه را بگذارید', 'Set the base URL'],\n    'step.2.p': ['به‌جای آدرس OpenAI، دامنهٔ همین سرویس را در پیکربندی ابزار یا ابزار توسعهٔ خودتان وارد کنید؛ یک بار می‌گذارید و تمام.', 'Instead of the OpenAI address, point your SDK or tool at this deployment\\'s domain. Set it once and you are done.'],\n    'step.3.t': ['مدل را فرا بخوانید', 'Call any model'],\n    'step.3.p': ['نام هر مدلی که می‌خواهید را بفرستید — گفتگو، بینایی، کدنویسی، جست‌وجوی وب، تبدیل گفتار و… فهرست کامل در صفحهٔ مدل‌ها.', 'Send the name of any model you want — chat, vision, coding, web search, speech and more. The full list is on the Models page.'],\n    'step.4.t': ['پاسخ بگیرید', 'Get the response'],\n    'step.4.p': ['مسیریاب درخواست را در کسری از ثانیه تحلیل می‌کند، سالم‌ترین کانال را برمی‌گزیند و پاسخ را — جریانی یا کامل — همان‌گونه که انتظار دارید برمی‌گرداند.', 'The router analyzes the request in a fraction of a second, picks the healthiest channel and returns the response — streaming or complete — exactly as you expect.'],\n\n    /* home — build your own */\n    'home.build.kicker': ['متن‌باز · میزبانی شخصی', 'open source · self-hosted'],\n    'home.build.title': ['این پلتفرم را برای خودت بساز', 'Build your own instance'],\n    'home.build.sub': ['تمام این دروازه متن‌باز است و سورس کاملش در گیت‌هاب قرار دارد. همین حالا می‌توانید نسخهٔ خودتان را با دامنهٔ خودتان بسازید: انتشار روی Cloudflare Workers کلاً از داخل مرورگر و بدون هیچ ترمینالی انجام می‌شود و رایگان است — یا با یک دستور روی سرور خودتان اجرایش کنید.',\n      'The whole gateway is open source and lives on GitHub. You can spin up your own instance on your own domain right now: deploying to Cloudflare Workers is done entirely from the browser with no terminal at all, on the free plan — or run it on your own machine with a single command.'],\n    'home.build.cta1': ['دریافت سورس از گیت‌هاب', 'Get the source on GitHub'],\n    'home.build.cta2': ['راهنمای کامل انتشار', 'Full deployment guide'],\n    'bstep.1.t': ['سورس را بگیرید', 'Grab the source'],\n    'bstep.1.p': ['از مخزن گیت‌هاب — دریافت ZIP یا <span class=\"mono\" style=\"font-size:.72rem\">git clone</span>', 'From the GitHub repository — download the ZIP or <span class=\"mono\" style=\"font-size:.72rem\">git clone</span>'],\n    'bstep.2.t': ['روی Cloudflare منتشر کنید', 'Deploy on Cloudflare'],\n    'bstep.2.p': ['کد را در پیشخوان Workers جای‌گذاری کنید و یک پایگاه‌دادهٔ D1 و اتصال Workers AI به آن بدهید — بدون ترمینال، روی طرح رایگان', 'Paste the code in the Workers dashboard and attach a D1 database plus the Workers AI binding — no terminal, on the free plan'],\n    'bstep.3.t': ['یا با Node.js اجرا کنید', '… or run it with Node.js'],\n    'bstep.3.p': ['روی سرور یا سیستم خودتان: <span class=\"mono\" style=\"font-size:.72rem\">node server.js</span> — بدون هیچ پیش‌نیازی', 'On your own server or machine: <span class=\"mono\" style=\"font-size:.72rem\">node server.js</span> — zero dependencies'],\n    'bstep.4.t': ['دامنه و پنل', 'Domain & panel'],\n    'bstep.4.p': ['دامنهٔ خود را وصل کنید، با <span class=\"mono\" dir=\"ltr\" style=\"font-size:.72rem\">#Admin</span> وارد پنل شوید و سرویس‌ها و کلیدهایتان را اضافه کنید', 'Attach your domain, open <span class=\"mono\" dir=\"ltr\" style=\"font-size:.72rem\">#Admin</span> to set the panel password, then add your providers and keys'],\n\n    /* home — why */\n    'home.why.sub': ['یک زیرساخت، همهٔ امکانات', 'One platform, every capability'],\n    'feat.1.t': ['سازگار با همه‌چیز', 'Works with everything'],\n    'feat.1.p': ['هر اپلیکیشنی که با OpenAI کار می‌کند بدون یک خط تغییر کد وصل می‌شود؛ Anthropic و Gemini هم با پروتکل خودشان پشتیبانی می‌شوند.', 'Any app that talks to OpenAI connects without changing a line of code; Anthropic and Gemini are supported over their own protocols.'],\n    'feat.2.t': ['تشخیص هوشمند درخواست', 'Smart request routing'],\n    'feat.2.p': ['مسیریاب هر درخواست را تحلیل می‌کند: اگر میان گفتگو تصویر بیاید مدل بینایی، اگر ابزار جست‌وجوی وب بخواهد مدل جست‌وجوگر، و اگر صدا بفرستید مدل صوتی — همان لحظه و خودکار به کار گرفته می‌شود.', 'The router inspects every request: if an image shows up mid-chat it brings in a vision model, a web-search tool brings in a search model, and audio gets a voice model — instantly and automatically.'],\n    'feat.3.t': ['چند سرویس، چند کلید', 'Many providers, many keys'],\n    'feat.3.p': ['هر تعداد سرویس‌دهنده و کلید بالادست اضافه کنید؛ تعویض خودکار به بهترین کانال، چرخش کلیدها، توازن بار و جابه‌جایی اضطراری برای پایداری بیشتر.', 'Add as many upstream providers and keys as you like; automatic best-channel switching, key rotation, load balancing and failover keep things stable.'],\n    'feat.4.t': ['مدیریت مصرف', 'Usage control'],\n    'feat.4.p': ['برای هر کلید می‌توانید سقف دلاری، سقف توکن، تعداد درخواست، فهرست مدل‌ها و نرخ درخواست در دقیقه تعیین کنید و گزارش کامل مصرف را ببینید.', 'For every key you can set a dollar cap, token cap, request count, model allow-list and requests-per-minute limit — with full usage logs.'],\n    'feat.5.t': ['کلیدهای شما خصوصی می‌مانند', 'Your keys stay private'],\n    'feat.5.p': ['کلیدهای اصلی سرویس‌ها فقط در پنل شما ذخیره می‌شوند؛ بیرون از سرویس تنها کلیدهای sk-gp دیده می‌شوند که هر لحظه قابل بازسازی و توقف‌اند.', 'Your upstream provider keys are stored only in your panel; outside it, only sk-gp keys are ever visible — and you can rotate or revoke them at any moment.'],\n    'feat.6.t': ['آماده برای ابزارهای کدنویسی', 'Ready for coding tools'],\n    'feat.6.p': ['Claude Code، Codex CLI، Cursor، Aider و ده‌ها ابزار دیگر مستقیم به همین آدرس پایه وصل می‌شوند — راهنمای اتصال هرکدام در صفحهٔ ابزارها.', 'Claude Code, Codex CLI, Cursor, Aider and dozens of other tools connect straight to this base URL — the Tools page has a guide for each one.'],\n\n    /* home — endpoints + status + tools preview */\n    'home.ep.title': ['مسیرهای دسترسی', 'API endpoints'],\n    'home.ep.sub': ['فرمت استاندارد — با همان ابزارهایی که می‌شناسید', 'Standard formats — with the SDKs you already know'],\n    'ep.chat': ['گفتگو', 'Chat'], 'ep.models': ['فهرست مدل‌ها', 'Model list'], 'ep.embed': ['برداری‌سازی متن', 'Embeddings'],\n    'ep.anthropic': ['فرمت Anthropic', 'Anthropic format'], 'ep.gemini': ['فرمت Gemini', 'Gemini format'],\n    'ep.image': ['تولید تصویر', 'Images'], 'ep.speech': ['تبدیل گفتار', 'Speech'], 'ep.prefix': ['پیشوند اختیاری', 'Optional prefix'],\n    'home.st.title': ['تابلوی وضعیت زنده', 'Live status board'],\n    'home.st.sub': ['سلامت لحظه‌ای کانال‌های بالادست از دید خودِ مسیریاب', 'Instant health of upstream channels, as seen by the router itself'],\n    'home.st.link': ['بررسی سلامت سرویس', 'Service health'],\n    'st.ok': ['سالم', 'healthy'], 'st.deg': ['نامطمئن', 'degraded'], 'st.down': ['قطع', 'down'], 'st.unk': ['تست‌نشده', 'untested'],\n    'st.free': ['رایگان', 'free'],\n    'st.meta': ['{k} کلید · {m} مدل', '{k} keys · {m} models'],\n    'home.st.off': ['تابلوی وضعیت عمومی فعلاً فعال نیست.', 'The public status board is currently disabled.'],\n    'home.st.auto': ['به‌طور خودکار هر ۴۵ ثانیه به‌روز می‌شود', 'Auto-refreshes every 45 seconds'],\n    'home.tools.title': ['ابزارهایی که وصل می‌شوند', 'Tools that plug right in'],\n    'home.tools.sub': ['راهنمای اتصال هرکدام در صفحهٔ ابزارها', 'Connection guides for each one on the Tools page'],\n    'home.tools.more': ['مشاهدهٔ همهٔ ابزارها', 'See all tools'],\n    'badge.cli': ['خط فرمان', 'CLI'], 'badge.ide': ['ویرایشگر', 'IDE'], 'badge.ext': ['افزونه', 'Extension'], 'badge.app': ['اپلیکیشن', 'App'],\n\n    /* models */\n    'models.title': ['مدل‌های موجود', 'Available models'],\n    'models.sub': ['همهٔ مدل‌هایی که با کلید API Router قابل فراخوانی‌اند — دسته‌بندی‌شده بر پایهٔ قابلیت: بینایی، گفتار به متن، جست‌وجوی وب، کدنویسی و…',\n      'Every model you can call with an API Router key — grouped by capability: vision, speech-to-text, web search, coding and more.'],\n    'models.search': ['جست‌وجوی مدل…', 'Search models…'],\n    'models.all': ['همه', 'All'],\n    'models.none': ['با این پالایه مدلی پیدا نشد.', 'No models match this filter.'],\n    'models.empty': ['هنوز کانالی اضافه نشده است.', 'No channels configured yet.'],\n    'models.count': ['{n} مدل', '{n} models'],\n    'models.free': ['رایگان', 'free'],\n    'models.price.note': ['قیمت‌ها برآورد دلاری به‌ازای هر یک میلیون توکن است و مبنای محاسبهٔ سهمیهٔ کلیدهاست.',\n      'Prices are estimated USD per 1M tokens — the basis for key quota accounting.'],\n    'models.price.in': ['ورودی', 'in'], 'models.price.out': ['خروجی', 'out'],\n\n    /* tools */\n    'tools.title': ['ابزارها و دستیارهای کدنویسی', 'Coding tools & agents'],\n    'tools.sub': ['محبوب‌ترین دستیارها و نرم‌افزارها — پیوندها به صفحهٔ رسمی هر ابزار است و همیشه آخرین نسخه را می‌بینید؛ برای هرکدام روش اتصال به API Router هم آمده است.',\n      'The most popular agents and apps — links go to each tool\\'s official page, and every card shows how to point it at API Router.'],\n    'tools.official': ['صفحهٔ رسمی', 'Official page'],\n    'tools.connect': ['اتصال به API Router', 'Connect to API Router'],\n\n    /* docs */\n    'docs.title': ['مستندات', 'Documentation'],\n    'docs.sub': ['همه‌چیز برای شروع با کلید API Router — نمونه‌کدها به‌طور خودکار با کلید خودتان پر می‌شوند', 'Everything you need to start with an API Router key — samples auto-fill with your own key'],\n    'docs.key': ['کلید خود را اینجا بگذارید (فقط در مرورگر خودتان ذخیره می‌شود):', 'Paste your key here (stored only in your own browser):'],\n    'docs.sec.start': ['شروع سریع', 'Quick start'],\n    'docs.sec.baseurl': ['آدرس پایه و کلید', 'Base URL & key'],\n    'docs.sec.endpoints': ['مسیرهای دسترسی', 'Endpoints'],\n    'docs.sec.samples': ['نمونه‌کدها', 'Sample code'],\n    'docs.sec.smart': ['مسیریابی هوشمند', 'Smart routing'],\n    'docs.sec.clients': ['اتصال ابزارها', 'Connect your tools'],\n    'docs.sec.build': ['ساخت نسخه خودتان', 'Self-hosting'],\n    'docs.sec.free': ['مدل‌های رایگان', 'Free models'],\n    'docs.sec.errors': ['خطاها', 'Errors'],\n    'docs.sec.limits': ['سهمیه و نرخ', 'Quotas & rate limits'],\n    'docs.sec.faq': ['پرسش‌های پرتکرار', 'FAQ'],\n    'docs.headers': ['هدرها', 'Headers'],\n  };\n  const t = (k, v) => {\n    const e = T[k];\n    let s = e ? (LANG === 'en' ? e[1] : e[0]) : k;\n    if (v) for (const x of Object.keys(v)) s = s.split('{' + x + '}').join(v[x]);\n    return s;\n  };\n  const num = n => Number(n || 0).toLocaleString(LANG === 'fa' ? 'fa-IR' : 'en-US');\n  const faDigits = s => String(s).replace(/\\d/g, d => '۰۱۲۳۴۵۶۷۸۹'[d]);\n  const nNum = n => LANG === 'fa' ? faDigits(n) : String(n);\n  const nBadge = n => LANG === 'fa' ? faDigits(String(n).padStart(2, '0')) : String(n).padStart(2, '0');\n\n  function applyLang(re) {\n    document.documentElement.lang = LANG;\n    document.documentElement.dir = LANG === 'fa' ? 'rtl' : 'ltr';\n    $$('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });\n    const lb = $('#langBtn');\n    if (lb) { lb.querySelector('span').textContent = LANG === 'fa' ? 'EN' : 'FA'; lb.title = t('lang.switch'); }\n    if (re) route();\n  }\n\n  /* ---------- icons ---------- */\n  const IC = {\n    search: '<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><circle cx=\"11\" cy=\"11\" r=\"7\"/><path d=\"m21 21-4.3-4.3\"/></svg>',\n    copy: '<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><rect x=\"9\" y=\"9\" width=\"12\" height=\"12\" rx=\"2\"/><path d=\"M5 15V5a2 2 0 0 1 2-2h10\"/></svg>',\n    zap: '<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"M13 2 3 14h8l-1 8 11-13h-9l1-7Z\"/></svg>',\n    key: '<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><circle cx=\"8\" cy=\"14\" r=\"4.5\"/><path d=\"m11.5 10.5 8-8 2 2-2 2 2 2-3 3-2-2-2 2\"/></svg>',\n    shield: '<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"M12 2 4 6v6c0 5 3.4 8.6 8 10 4.6-1.4 8-5 8-10V6l-8-4Z\"/></svg>',\n    layers: '<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"m12 2 9 5-9 5-9-5 9-5Z\"/><path d=\"m3 12 9 5 9-5M3 17l9 5 9-5\"/></svg>',\n    swit: '<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"M16 3h5v5M8 21H3v-5\"/><path d=\"M21 3 12 12M3 21l9-9\"/></svg>',\n    chart: '<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"M3 3v18h18\"/><path d=\"M7 15l4-5 3 3 5-7\"/></svg>',\n    book: '<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"M4 4h9a3 3 0 0 1 3 3v13H7a3 3 0 0 0-3 3V4Z\"/><path d=\"M20 4v16h-4\"/></svg>',\n    term: '<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"m5 7 5 5-5 5\"/><path d=\"M13 17h6\"/></svg>',\n    download: '<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"M12 3v12m0 0 4-4m-4 4-4-4\"/><path d=\"M4 21h16\"/></svg>',\n    refresh: '<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"M21 12a9 9 0 1 1-2.6-6.4\"/><path d=\"M21 3v6h-6\"/></svg>',\n    github: '<svg viewBox=\"0 0 24 24\" fill=\"currentColor\"><path d=\"M12 .5A11.5 11.5 0 0 0 .5 12a11.5 11.5 0 0 0 7.86 10.92c.58.1.79-.25.79-.56v-2.17c-3.2.7-3.87-1.37-3.87-1.37-.53-1.33-1.28-1.68-1.28-1.68-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.55-.29-5.23-1.28-5.23-5.68 0-1.26.45-2.28 1.19-3.09-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.18 1.18a11 11 0 0 1 5.79 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.83 1.19 3.09 0 4.41-2.69 5.38-5.25 5.67.41.36.78 1.05.78 2.13v3.16c0 .31.2.67.8.55A11.5 11.5 0 0 0 23.5 12 11.5 11.5 0 0 0 12 .5Z\"/></svg>',\n    brain: '<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"M9.5 2A2.5 2.5 0 0 0 7 4.5v.55A3.5 3.5 0 0 0 4.5 8.5c0 .64.17 1.23.47 1.75A3.5 3.5 0 0 0 3 13.5 3.5 3.5 0 0 0 6 17v.5A2.5 2.5 0 0 0 8.5 20c1.2 0 2.2-.83 2.45-1.94A2.5 2.5 0 0 0 13.5 20a2.5 2.5 0 0 0 2.5-2.5V17a3.5 3.5 0 0 0 3-3.5 3.5 3.5 0 0 0-1.97-3.14c.3-.52.47-1.11.47-1.75a3.5 3.5 0 0 0-3-3.47V4.5A2.5 2.5 0 0 0 12.5 2c-1.2 0-2.25.83-2.5 1.94\"/><path d=\"M12 2v20\"/></svg>',\n    up: '<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"M12 19V5m0 0-6 6m6-6 6 6\"/></svg>',\n  };\n\n  /* ---------- constants ---------- */\n  const GITHUB_URL = 'https://github.com/Mohammad-amin-sabouhi/API-Router';\n  const CAPS_META = {\n    chat: { fa: 'گفتگو و چت', en: 'Chat' },\n    vision: { fa: 'بینایی (تصویر)', en: 'Vision' },\n    reasoning: { fa: 'استدلال', en: 'Reasoning' },\n    code: { fa: 'کدنویسی', en: 'Coding' },\n    websearch: { fa: 'جست‌وجوی وب', en: 'Web search' },\n    audiochat: { fa: 'گفتگوی صوتی', en: 'Voice chat' },\n    stt: { fa: 'گفتار به متن', en: 'Speech-to-text' },\n    tts: { fa: 'متن به گفتار', en: 'Text-to-speech' },\n    embed: { fa: 'برداری‌سازی', en: 'Embeddings' },\n    rerank: { fa: 'مرتب‌سازی مجدد', en: 'Reranking' },\n    imagegen: { fa: 'تولید تصویر', en: 'Image generation' },\n    video: { fa: 'تولید ویدئو', en: 'Video generation' },\n    moderation: { fa: 'ایمنی محتوا', en: 'Moderation' },\n  };\n  const CAP_GROUP_ORDER = ['chat', 'vision', 'reasoning', 'code', 'websearch', 'audiochat', 'stt', 'tts', 'embed', 'imagegen', 'video', 'rerank', 'moderation'];\n  const capLabel = c => CAPS_META[c] ? CAPS_META[c][LANG] : c;\n  const capBadge = c => CAPS_META[c] ? `<i class=\"capb c-${c}\" title=\"${esc(capLabel(c))}\">${esc(capLabel(c))}</i>` : '';\n\n  /* ---------- state / data ---------- */\n  const state = { modelsQuery: '', modelsCap: '' };\n  let statsPromise = null;\n  let statusTimer = null;\n  function getStats() {\n    if (!statsPromise) statsPromise = fetch('/api/public/stats').then(r => r.json()).catch(() => null);\n    return statsPromise;\n  }\n  function resetStats() { statsPromise = null; }\n\n  function myKey() { return store.get('key') || 'sk-gp-YOUR-KEY'; }\n  function withKey(text) { return text.split('sk-gp-YOUR-KEY').join(myKey()).split('ORIGIN').join(ORIGIN); }\n  const usd = v => '$' + Number(v || 0).toFixed(2).replace(/\\.00$/, '').replace(/(\\.\\d)0$/, '$1');\n\n  /* ---------- code block ---------- */\n  let codeUid = 0;\n  function codeBlock(tabs) {\n    const id = 'ct' + (++codeUid);\n    const tabBtns = tabs.map((x, i) => `<button data-ct=\"${id}\" data-i=\"${i}\" class=\"${i === 0 ? 'on' : ''}\">${esc(x.label)}</button>`).join('');\n    const panes = tabs.map((x, i) => `\n      <div class=\"codebox\" data-pane=\"${id}\" style=\"${i === 0 ? '' : 'display:none'}\">\n        <button class=\"copy-btn\" data-copy>${IC.copy} ${t('ui.copy')}</button>\n        <pre>${esc(withKey(x.code))}</pre>\n      </div>`).join('');\n    return `<div class=\"codewrap\"><div class=\"codetabs\">${tabBtns}</div>${panes}</div>`;\n  }\n\n  /* ================= VIEWS ================= */\n\n  /* ---------- home ---------- */\n  function renderKicker(s) {\n    const el = $('#heroKick');\n    if (!el) return;\n    const h = (s && s.health) || [];\n    el.classList.remove('warn', 'bad');\n    if (!h.length) { el.querySelector('.kt').textContent = t('hero.kicker.live'); return; }\n    const downs = h.filter(p => p.state === 'down').length;\n    const degs = h.filter(p => p.state === 'degraded').length;\n    if (downs) { el.classList.add('bad'); el.querySelector('.kt').textContent = t('hero.kicker.bad'); }\n    else if (degs) { el.classList.add('warn'); el.querySelector('.kt').textContent = t('hero.kicker.warn'); }\n    else el.querySelector('.kt').textContent = t('hero.kicker.ok');\n  }\n\n  function renderStatus(s) {\n    const el = $('#homeStatus');\n    if (!el) return;\n    const h = (s && s.health) || [];\n    if (!h.length) { el.innerHTML = `<div class=\"empty\">${t('home.st.off')}</div>`; return; }\n    const states = { ok: [t('st.ok'), 'stt-ok'], degraded: [t('st.deg'), 'stt-deg'], down: [t('st.down'), 'stt-down'], unknown: [t('st.unk'), 'stt-unk'] };\n    el.innerHTML = `<div class=\"status-board\">` + h.map(p => {\n      const st = states[p.state] || states.unknown;\n      return `<div class=\"stt-row\">\n        <span class=\"stt-dot-big ${st[1]}\"></span>\n        <span class=\"stt-name\">${esc(p.name)}${p.free ? ` <span class=\"stt-free\">${t('st.free')}</span>` : ''}</span>\n        <span class=\"stt-meta\">${t('st.meta', { k: num(p.keys), m: num(p.models) })}</span>\n        <span class=\"stt-lat\">${p.latencyMs ? num(p.latencyMs) + 'ms' : '—'}</span>\n        <span class=\"stt-state ${st[1]}\">${st[0]}</span>\n      </div>`;\n    }).join('') + `</div>\n    <div class=\"st-foot\"><span class=\"st-auto\">${IC.refresh} ${t('home.st.auto')}</span>\n    <a class=\"btn ghost small\" href=\"/healthz\" target=\"_blank\" rel=\"noopener\">${t('home.st.link')} <span class=\"mono\" dir=\"ltr\">/healthz</span> →</a></div>`;\n  }\n\n  function viewHome(app) {\n    const F = [\n      [IC.swit, t('feat.1.t'), t('feat.1.p')],\n      [IC.brain, t('feat.2.t'), t('feat.2.p')],\n      [IC.layers, t('feat.3.t'), t('feat.3.p')],\n      [IC.chart, t('feat.4.t'), t('feat.4.p')],\n      [IC.shield, t('feat.5.t'), t('feat.5.p')],\n      [IC.term, t('feat.6.t'), t('feat.6.p')],\n    ];\n    const steps = [1, 2, 3, 4].map(i => `\n      <div class=\"step\"><div class=\"n\">${nBadge(i)}</div><h3>${t('step.' + i + '.t')}</h3><p>${t('step.' + i + '.p')}</p>\n        <div class=\"snip\">${esc(withKey(['Authorization: Bearer sk-gp-YOUR-KEY', 'base_url = \"ORIGIN/v1\"', '\"model\": \"gpt-4o\"', '\"content\": \"…\"'][i - 1]))}</div></div>`).join('');\n    const bsteps = [1, 2, 3, 4].map(i => `\n      <div class=\"bstep\"><span class=\"bnum mono\">${nNum(i)}</span><div><b>${t('bstep.' + i + '.t')}</b><span>${t('bstep.' + i + '.p')}</span></div></div>`).join('');\n    const chips = [\n      ['POST /v1/chat/completions', 'ep.chat'], ['GET /v1/models', 'ep.models'], ['POST /v1/embeddings', 'ep.embed'],\n      ['POST /v1/messages', 'ep.anthropic'], ['POST /v1beta/models/{m}:generateContent', 'ep.gemini'],\n      ['POST /v1/images/generations', 'ep.image'], ['POST /v1/audio/speech', 'ep.speech'],\n      ['/openai/* · /anthropic/* · /gemini/*', 'ep.prefix'],\n    ].map(([m, k]) => `<span class=\"chip\"><span class=\"m\">${esc(m)}</span><span class=\"tag\">${t(k)}</span></span>`).join('');\n\n    app.innerHTML = `\n      <div class=\"fade-in\">\n      <div class=\"hero\">\n        <div class=\"hero-kicker\" id=\"heroKick\"><span class=\"pulse\"></span> <span class=\"kt\">${t('hero.kicker.live')}</span></div>\n        <h1>${t('hero.title.first')} <span class=\"grad\">${t('hero.title.rest')}</span></h1>\n        <p class=\"hero-sub\">${t('hero.sub')}</p>\n        <div class=\"hero-cta\">\n          <a class=\"btn primary\" href=\"#/docs\">${IC.zap} ${t('hero.cta.docs')}</a>\n          <a class=\"btn gh-btn\" href=\"${GITHUB_URL}\" target=\"_blank\" rel=\"noopener\">${IC.github} ${t('hero.cta.github')}</a>\n        </div>\n        <div class=\"hero-base\"><span class=\"lbl\">${t('hero.base.label')}</span><span class=\"url\">${esc(V1)}</span><button data-copy-text=\"${esc(V1)}\">${IC.copy} ${t('ui.copy')}</button></div>\n        <div class=\"stats\" id=\"heroStats\"></div>\n      </div>\n\n      <div class=\"section\">\n        <div class=\"dots\"><i></i><i></i><i></i></div>\n        <div class=\"sec-head\"><div class=\"sec-title\"><span class=\"hash\">#</span> ${t('home.how.title')}</div><div class=\"sec-sub\">${t('home.how.sub')}</div></div>\n        <div class=\"steps\">${steps}</div>\n      </div>\n\n      <div class=\"section\">\n        <div class=\"build\">\n          <div class=\"build-grid\">\n            <div class=\"build-main\">\n              <div class=\"kicker mono\">${t('home.build.kicker')}</div>\n              <h2>${t('home.build.title')}</h2>\n              <p class=\"build-sub\">${t('home.build.sub')}</p>\n              <div class=\"build-cta\">\n                <a class=\"btn primary\" href=\"${GITHUB_URL}\" target=\"_blank\" rel=\"noopener\">${IC.github} ${t('home.build.cta1')}</a>\n                <a class=\"btn\" href=\"#doc-build\">${IC.book} ${t('home.build.cta2')}</a>\n              </div>\n              <div class=\"repo-card mono\" data-copy-text=\"${GITHUB_URL}\" title=\"${t('ui.clickCopy')}\">\n                ${IC.github}<span>${GITHUB_URL.replace('https://', '')}</span>${IC.copy}\n              </div>\n            </div>\n            <div class=\"build-side\">${bsteps}</div>\n          </div>\n        </div>\n      </div>\n\n      <div class=\"section\">\n        <div class=\"dots\"><i></i><i></i><i></i></div>\n        <div class=\"sec-head\"><div class=\"sec-title\">چرا <span class=\"grad mono\" style=\"font-weight:800\" dir=\"ltr\">API Router</span>؟</div><div class=\"sec-sub\">${t('home.why.sub')}</div></div>\n        <div class=\"grid g3\">${F.map(([ic, h, p]) => `<div class=\"card feat\"><div class=\"ic\">${ic}</div><h3>${h}</h3><p>${p}</p></div>`).join('')}</div>\n      </div>\n\n      <div class=\"section\">\n        <div class=\"dots\"><i></i><i></i><i></i></div>\n        <div class=\"sec-head\"><div class=\"sec-title\"><span class=\"hash\">#</span> ${t('home.ep.title')}</div><div class=\"sec-sub\">${t('home.ep.sub')}</div></div>\n        <div class=\"chips\">${chips}</div>\n      </div>\n\n      <div class=\"section\">\n        <div class=\"dots\"><i></i><i></i><i></i></div>\n        <div class=\"sec-head\"><div class=\"sec-title\"><span class=\"hash\">#</span> ${t('home.st.title')}</div><div class=\"sec-sub\">${t('home.st.sub')}</div></div>\n        <div id=\"homeStatus\"><div class=\"skeleton\"><div class=\"bar\"></div><div class=\"bar\" style=\"max-width:340px\"></div></div></div>\n      </div>\n\n      <div class=\"section\">\n        <div class=\"dots\"><i></i><i></i><i></i></div>\n        <div class=\"sec-head\"><div class=\"sec-title\"><span class=\"hash\">#</span> ${t('home.tools.title')}</div><div class=\"sec-sub\">${t('home.tools.sub')}</div></div>\n        <div class=\"grid g4\" id=\"homeTools\"></div>\n        <div style=\"margin-top:20px\"><a class=\"btn ghost\" href=\"#/tools\">${t('home.tools.more')} →</a></div>\n      </div>\n      </div>`;\n\n    /* stats + kicker + status board */\n    getStats().then(s => {\n      renderKicker(s);\n      const el = $('#heroStats');\n      if (el) {\n        if (!s || !s.ok) { el.innerHTML = ''; }\n        else {\n          el.innerHTML = [\n            [t('stat.models'), s.models], [t('stat.requests'), s.requests],\n            [t('stat.providers'), s.providers], [t('stat.tokens'), s.tokens],\n          ].map(([l, v]) => `<div class=\"stat\"><div class=\"v\" data-count=\"${Number(v) || 0}\">${LANG === 'fa' ? '۰' : '0'}</div><div class=\"l\">${l}</div></div>`).join('');\n          $$('[data-count]', el).forEach((n, i) => animateCount(n, Number(n.dataset.count), i * 90));\n        }\n      }\n      renderStatus(s);\n    });\n\n    /* tools preview */\n    $('#homeTools').innerHTML = TOOLS.slice(0, 4).map(x => `\n      <div class=\"card feat\"><div class=\"ic mono\" style=\"font-weight:800\">${esc(x.initials)}</div><h3>${esc(x.name)}</h3><p>${esc(x.short[LANG])}</p>\n        <div class=\"badges\"><span class=\"badge ${esc(x.types[0])}\">${t('badge.' + x.types[0])}</span></div></div>`).join('');\n\n    /* auto-refresh the live board every 45 s */\n    if (statusTimer) clearInterval(statusTimer);\n    statusTimer = setInterval(async () => {\n      if (!$('#homeStatus')) { clearInterval(statusTimer); statusTimer = null; return; }\n      resetStats();\n      const s = await getStats();\n      if ($('#homeStatus')) { renderKicker(s); renderStatus(s); }\n    }, 45000);\n  }\n\n  function animateCount(el, target, delay) {\n    const dur = 900, t0 = performance.now() + (delay || 0);\n    function frame(now) {\n      if (now < t0) { requestAnimationFrame(frame); return; }\n      const p = Math.min(1, (now - t0) / dur);\n      el.textContent = num(Math.round(target * (1 - Math.pow(1 - p, 3))));\n      if (p < 1) requestAnimationFrame(frame);\n    }\n    requestAnimationFrame(frame);\n  }\n\n  /* ---------- models ---------- */\n  function viewModels(app) {\n    app.innerHTML = `<div class=\"wrap fade-in\">\n      <div class=\"sec-head\"><div class=\"sec-title\"><span class=\"hash\">#</span> ${t('models.title')}</div>\n        <div class=\"sec-sub\">${t('models.sub')}</div></div>\n      <div class=\"lb-tools\">\n        <div class=\"search\">${IC.search}<input id=\"mSearch\" placeholder=\"${t('models.search')}\" value=\"${esc(state.modelsQuery)}\" /></div>\n        <div class=\"capchips\" id=\"mChips\"></div>\n      </div>\n      <p class=\"price-note\">${t('models.price.note')}</p>\n      <div id=\"mBody\"><div class=\"skeleton\"><div class=\"bar\"></div><div class=\"bar\" style=\"max-width:360px\"></div></div></div>\n    </div>`;\n    getStats().then(s => {\n      const body = $('#mBody');\n      const chipsEl = $('#mChips');\n      if (!s || !s.ok) { body.innerHTML = `<div class=\"empty\">${t('models.empty')}</div>`; return; }\n      const freeSet = new Set(s.freeModels || []);\n      const cats = s.modelCats || {};\n      const pricing = s.modelPricing || {};\n      const allIds = (s.modelIds || []).slice().sort();\n\n      const groupsOf = ids => {\n        const byPrimary = new Map();\n        for (const id of ids) {\n          const caps = cats[id] || ['chat'];\n          let primary = 'chat';\n          for (const c of CAP_GROUP_ORDER) if (caps.includes(c) && c !== 'chat') {\n            if (c === 'vision' && !/vision|-vl$|-vl-|(^|[^a-z])vl([^a-z]|$)|llava|pixtral|moondream|idefics|intern-?vl|cogvlm|glm-4v|step-1v|minicpm-?v/i.test(id)) break;\n            primary = c; break;\n          }\n          if (!byPrimary.has(primary)) byPrimary.set(primary, []);\n          byPrimary.get(primary).push({ id, caps });\n        }\n        return CAP_GROUP_ORDER.filter(g => byPrimary.has(g)).map(g => [g, byPrimary.get(g)]);\n      };\n      const render = () => {\n        const chip = state.modelsCap || '';\n        let ids = allIds.filter(id => !state.modelsQuery || id.toLowerCase().includes(state.modelsQuery.toLowerCase()));\n        if (chip) ids = ids.filter(id => (cats[id] || []).includes(chip));\n        if (!ids.length) {\n          body.innerHTML = `<div class=\"empty\">${allIds.length ? t('models.none') : t('models.empty')}</div>`;\n          return;\n        }\n        body.innerHTML = groupsOf(ids).map(([g, list]) => `\n          <div class=\"fam\">\n            <div class=\"fam-head\">\n              <span class=\"fam-ic\">${capBadge(g)}</span>\n              <span class=\"fam-name\">${esc(capLabel(g))}</span>\n              <span class=\"fam-count\">${t('models.count', { n: num(list.length) })}</span>\n            </div>\n            <div class=\"model-grid\">${list.map(m => {\n              const pr = pricing[m.id];\n              return `<div class=\"model-item\">\n                <span class=\"m-name\">${esc(m.id)}${freeSet.has(m.id) ? ` <span class=\"m-free\">${t('models.free')}</span>` : ''}</span>\n                ${pr ? `<span class=\"m-price\"><b>${t('models.price.in')}</b> ${usd(pr.in)} · <b>${t('models.price.out')}</b> ${usd(pr.out)} <i>/ 1M</i></span>` : ''}\n                <span class=\"caps\">${m.caps.filter(c => c !== 'chat' || m.caps.length === 1).map(capBadge).join('')}</span>\n              </div>`;\n            }).join('')}</div>\n          </div>`).join('');\n      };\n      const chipList = [['', t('models.all'), allIds.length], ...CAP_GROUP_ORDER\n        .map(c => [c, capLabel(c), allIds.filter(id => (cats[id] || []).includes(c)).length])\n        .filter(([, , n]) => n > 0)];\n      chipsEl.innerHTML = chipList.map(([c, label, n]) =>\n        `<button class=\"capchip ${(!c && !state.modelsCap) || state.modelsCap === c ? 'on' : ''}\" data-cap=\"${esc(c)}\">${esc(label)}<span class=\"c\">${num(n)}</span></button>`).join('');\n      chipsEl.querySelectorAll('[data-cap]').forEach(b => b.onclick = () => {\n        state.modelsCap = b.dataset.cap || '';\n        chipsEl.querySelectorAll('[data-cap]').forEach(x => x.classList.toggle('on', x === b));\n        render();\n      });\n      $('#mSearch').addEventListener('input', e => { state.modelsQuery = e.target.value; render(); });\n      render();\n    });\n  }\n\n  /* ---------- tools ---------- */\n  const TOOLS = [\n    {\n      name: 'Claude Code', vendor: 'Anthropic', initials: 'CC', types: ['cli'],\n      short: { fa: 'دستیار ترمینالی قدرتمند Anthropic برای کدنویسی — در VS Code و JetBrains هم هست.', en: 'Anthropic\\'s powerful terminal coding agent — also inside VS Code and JetBrains.' },\n      desc: { fa: 'دستیار رسمی Anthropic؛ ترمینال‌محور، با درک پروژه و اجرای ابزار. با متغیرهای محیطی به هر دروازهٔ سازگار با Anthropic وصل می‌شود.', en: 'Anthropic\\'s official terminal agent with project awareness and tool use. Connects to any Anthropic-compatible gateway via environment variables.' },\n      install: 'npm install -g @anthropic-ai/claude-code', url: 'https://claude.ai/claude-code',\n      cfg: { title: ['اتصال به API Router (متغیرهای محیطی)', 'Connect to API Router (env vars)'], code: 'export ANTHROPIC_BASE_URL=\"ORIGIN\"\\nexport ANTHROPIC_AUTH_TOKEN=\"sk-gp-YOUR-KEY\"\\nclaude' },\n    },\n    {\n      name: 'Codex CLI', vendor: 'OpenAI', initials: 'CX', types: ['cli'],\n      short: { fa: 'دستیار ترمینالی متن‌باز OpenAI با مدل‌های GPT.', en: 'OpenAI\\'s open-source terminal agent with GPT models.' },\n      desc: { fa: 'دستیار کدنویسی متن‌باز OpenAI؛ سرویس‌دهندهٔ سفارشیِ سازگار با OpenAI را در فایل پیکربندی می‌پذیرد.', en: 'OpenAI\\'s open-source coding agent; accepts a custom OpenAI-compatible provider in its config file.' },\n      install: 'npm install -g @openai/codex', url: 'https://chatgpt.com/codex',\n      cfg: { title: ['اتصال به API Router (~/.codex/config.toml)', 'Connect to API Router (~/.codex/config.toml)'], code: 'model = \"gpt-4o\"\\nmodel_provider = \"apirouter\"\\n\\n[model_providers.apirouter]\\nname = \"API Router\"\\nbase_url = \"ORIGIN/v1\"\\nenv_key = \"APIROUTER_API_KEY\"\\nwire_api = \"chat\"' },\n    },\n    {\n      name: 'Gemini CLI', vendor: 'Google', initials: 'GC', types: ['cli'],\n      short: { fa: 'دستیار رسمی Google با مدل‌های Gemini — متن‌باز.', en: 'Google\\'s official open-source Gemini agent.' },\n      desc: { fa: 'دستیار ترمینالی Google؛ از سرویس‌دهنده‌های سفارشیِ سازگار با OpenAI در تنظیمات پشتیبانی می‌کند (مطابق مستندات رسمی).', en: 'Google\\'s terminal agent; supports custom OpenAI-compatible providers in settings (per the official docs).' },\n      install: 'npm install -g @google/gemini-cli', url: 'https://github.com/google-gemini/gemini-cli',\n      cfg: { title: ['اتصال به API Router (~/.gemini/settings.json)', 'Connect to API Router (~/.gemini/settings.json)'], code: '{\\n  \"selectedType\": \"openai\",\\n  \"providers\": {\\n    \"apirouter\": {\\n      \"name\": \"API Router\",\\n      \"baseURL\": \"ORIGIN/v1\",\\n      \"apiKeyEnvVar\": \"APIROUTER_API_KEY\",\\n      \"models\": [{ \"id\": \"gpt-4o\", \"name\": \"gpt-4o\" }]\\n    }\\n  }\\n}' },\n    },\n    {\n      name: 'GitHub Copilot CLI', vendor: 'GitHub', initials: 'GH', types: ['cli'],\n      short: { fa: 'دستیار کدنویسی GitHub در ترمینال و همهٔ ویرایشگرهای اصلی.', en: 'GitHub\\'s coding companion in the terminal and every major IDE.' },\n      desc: { fa: 'دستیار و تکمیل کد GitHub که در VS Code، JetBrains و ترمینال کار می‌کند؛ با حساب GitHub فعال می‌شود.', en: 'GitHub\\'s agent and code completion in VS Code, JetBrains and the terminal; activates with a GitHub account.' },\n      install: 'npm install -g @github/copilot', url: 'https://github.com/features/copilot',\n    },\n    {\n      name: 'OpenCode', vendor: 'OpenSource', initials: 'OC', types: ['cli'],\n      short: { fa: 'دستیار کدنویسی متن‌باز با رابط ترمینالی زیبا و پشتیبانی از همهٔ سرویس‌دهنده‌ها.', en: 'Open-source coding agent with a beautiful TUI and support for every provider.' },\n      desc: { fa: 'دستیار ترمینالی متن‌باز (جایگزین Claude Code) که هر نشانیِ سازگار با OpenAI را می‌پذیرد.', en: 'Open-source terminal agent (a Claude Code alternative) that accepts any OpenAI-compatible endpoint.' },\n      install: 'npm install -g opencode-ai', url: 'https://opencode.ai',\n      cfg: { title: ['اتصال به API Router (opencode.json)', 'Connect to API Router (opencode.json)'], code: '{\\n  \"provider\": {\\n    \"apirouter\": {\\n      \"npm\": \"@ai-sdk/openai-compatible\",\\n      \"options\": { \"baseURL\": \"ORIGIN/v1\", \"apiKey\": \"sk-gp-YOUR-KEY\" },\\n      \"models\": { \"gpt-4o\": {} }\\n    }\\n  }\\n}' },\n    },\n    {\n      name: 'Aider', vendor: 'OpenSource', initials: 'AI', types: ['cli'],\n      short: { fa: 'همراه برنامه‌نویسی هوشمند در ترمینال — ویرایش مستقیم فایل‌ها + git.', en: 'AI pair programmer in the terminal — direct file edits + git.' },\n      desc: { fa: 'ابزار کلاسیک همراه‌برنامه‌نویسی که با هر مدل سازگار با OpenAI کار می‌کند و تغییرات را خودکار ثبت می‌کند.', en: 'The classic pair-programming tool that works with any OpenAI-compatible model and auto-commits changes.' },\n      install: 'python -m pip install aider-chat', url: 'https://aider.chat',\n      cfg: { title: ['اتصال به API Router', 'Connect to API Router'], code: 'export OPENAI_API_BASE=ORIGIN/v1\\nexport OPENAI_API_KEY=sk-gp-YOUR-KEY\\naider --model gpt-4o' },\n    },\n    {\n      name: 'Cursor', vendor: 'Cursor', initials: 'CU', types: ['ide'],\n      short: { fa: 'محبوب‌ترین ویرایشگر هوشمند برای کدنویسی با هوش مصنوعی.', en: 'The most popular AI-first code editor.' },\n      desc: { fa: 'ویرایشگر مبتنی بر VS Code با دستیار داخلی؛ در تنظیمات مدل‌ها می‌توان OpenAI سفارشی تعریف کرد.', en: 'A VS Code-based editor with a built-in agent; define a custom OpenAI provider in the Models settings.' },\n      install: '—', url: 'https://cursor.com/download',\n      cfg: { title: ['اتصال به API Router', 'Connect to API Router'], code: 'Settings → Models → OpenAI API Key:\\n  API Key:  sk-gp-YOUR-KEY\\n  Base URL: ORIGIN/v1\\n(enable the \"Override Base URL\" option)' },\n    },\n    {\n      name: 'Windsurf', vendor: 'Codeium', initials: 'WS', types: ['ide'],\n      short: { fa: 'ویرایشگر هوشمند با دستیار Cascade.', en: 'AI-first editor with the Cascade agent.' },\n      desc: { fa: 'ویرایشگر هوش‌محور با دستیار Cascade؛ مدل OpenAI سفارشی از تنظیمات مدل‌ها قابل تعریف است.', en: 'An AI-first editor with the Cascade agent; a custom OpenAI model can be added in the Models settings.' },\n      install: '—', url: 'https://windsurf.com/download',\n    },\n    {\n      name: 'Cline', vendor: 'OpenSource', initials: 'CL', types: ['ext'],\n      short: { fa: 'دستیار VS Code که خودش فایل می‌سازد، ترمینال می‌زند و اشکال‌زدایی می‌کند.', en: 'VS Code agent that creates files, runs terminals and debugs on its own.' },\n      desc: { fa: 'افزونهٔ محبوب VS Code؛ در تنظیمات، سرویس‌دهنده را روی «OpenAI Compatible» بگذارید و آدرس پایه و کلید را وارد کنید.', en: 'Popular VS Code extension; set the API provider to \"OpenAI Compatible\" and enter the base URL and key.' },\n      install: '—', url: 'https://marketplace.visualstudio.com/items?itemName=saoudrizwan.claude-dev',\n      cfg: { title: ['اتصال به API Router', 'Connect to API Router'], code: 'API Provider: OpenAI Compatible\\nBase URL:    ORIGIN/v1\\nAPI Key:     sk-gp-YOUR-KEY\\nModel ID:    gpt-4o' },\n    },\n    {\n      name: 'Roo Code', vendor: 'OpenSource', initials: 'RC', types: ['ext'],\n      short: { fa: 'نسخهٔ قدرتمند Cline با حالت‌های دستیارِ بیشتر.', en: 'A powerful Cline fork with more agent modes.' },\n      desc: { fa: 'افزونهٔ VS Code با حالت‌های معمار/کدنویس/پرسش؛ مثل Cline از هر نشانیِ سازگار با OpenAI پشتیبانی می‌کند.', en: 'VS Code extension with Architect/Code/Ask modes; like Cline it accepts any OpenAI-compatible endpoint.' },\n      install: '—', url: 'https://roocode.com',\n      cfg: { title: ['اتصال به API Router', 'Connect to API Router'], code: 'API Provider: OpenAI Compatible\\nBase URL:    ORIGIN/v1\\nAPI Key:     sk-gp-YOUR-KEY' },\n    },\n    {\n      name: 'Continue', vendor: 'OpenSource', initials: 'CT', types: ['ext'],\n      short: { fa: 'همراه متن‌باز برای VS Code و JetBrains.', en: 'Open-source assistant for VS Code and JetBrains.' },\n      desc: { fa: 'افزونهٔ کدنویسی متن‌باز؛ در فایل پیکربندی، هر سرویس‌دهندهٔ سفارشی با آدرس پایه تعریف می‌شود.', en: 'Open-source coding extension; define any custom provider with a base URL in its config file.' },\n      install: '—', url: 'https://continue.dev',\n      cfg: { title: ['اتصال به API Router (config.yaml)', 'Connect to API Router (config.yaml)'], code: 'models:\\n  - name: API Router\\n    provider: openai\\n    model: gpt-4o\\n    apiBase: ORIGIN/v1\\n    apiKey: sk-gp-YOUR-KEY' },\n    },\n    {\n      name: 'LibreChat', vendor: 'OpenSource', initials: 'LC', types: ['app'],\n      short: { fa: 'چت‌بات چندکاربرهٔ متن‌باز با ظاهر ChatGPT.', en: 'Open-source multi-user chat app with a ChatGPT look.' },\n      desc: { fa: 'رابط گفتگوی کامل برای میزبانی شخصی؛ در فایل پیکربندی، یک نشانی سفارشی تعریف کنید.', en: 'A full chat UI for self-hosting; define a custom endpoint in its YAML config.' },\n      install: '—', url: 'https://github.com/danny-avila/LibreChat',\n      cfg: { title: ['اتصال به API Router (librechat.yaml)', 'Connect to API Router (librechat.yaml)'], code: 'endpoints:\\n  custom:\\n    - name: API Router\\n      apiKey: sk-gp-YOUR-KEY\\n      baseURL: ORIGIN/v1\\n      models:\\n        default: [gpt-4o, claude-sonnet-4-5]' },\n    },\n    {\n      name: 'ChatBox', vendor: 'ChatboxAI', initials: 'CB', types: ['app'],\n      short: { fa: 'اپ دسکتاپ و موبایل برای گفتگو با هر مدل.', en: 'Desktop and mobile app to chat with any model.' },\n      desc: { fa: 'نرم‌افزار چندسکوییِ سبک؛ در تنظیمات، سرویس‌دهنده را OpenAI API بگذارید و نشانی میزبان را وارد کنید.', en: 'Lightweight cross-platform client; set the provider to OpenAI API and enter the API host.' },\n      install: '—', url: 'https://chatboxai.app',\n      cfg: { title: ['اتصال به API Router', 'Connect to API Router'], code: 'Settings → Model Provider → OpenAI API\\n  API Host: ORIGIN/v1\\n  API Key:  sk-gp-YOUR-KEY' },\n    },\n    {\n      name: 'SillyTavern', vendor: 'OpenSource', initials: 'ST', types: ['app'],\n      short: { fa: 'رابط پیشرفتهٔ گفتگو برای کاربران حرفه‌ای.', en: 'Advanced chat front end for power users.' },\n      desc: { fa: 'نرم‌افزار قدرتمند شخصی‌سازی شخصیت‌ها؛ از نشانی‌های سفارشیِ سازگار با OpenAI پشتیبانی می‌کند.', en: 'A powerful character-customization front end; supports custom OpenAI-compatible endpoints.' },\n      install: '—', url: 'https://github.com/SillyTavern/SillyTavern',\n      cfg: { title: ['اتصال به API Router', 'Connect to API Router'], code: 'API → Text Completion → Custom (OpenAI-compatible)\\n  Endpoint: ORIGIN/v1/chat/completions\\n  API Key:  sk-gp-YOUR-KEY' },\n    },\n  ];\n\n  function viewTools(app) {\n    app.innerHTML = `<div class=\"wrap fade-in\">\n      <div class=\"sec-head\"><div class=\"sec-title\"><span class=\"hash\">#</span> ${t('tools.title')}</div>\n        <div class=\"sec-sub\">${t('tools.sub')}</div></div>\n      <div class=\"tool-grid\">\n        ${TOOLS.map((x, i) => `\n        <div class=\"card tool\">\n          <div class=\"tool-top\"><div class=\"tool-logo\">${esc(x.initials)}</div>\n            <div><h3>${esc(x.name)}</h3><div class=\"vendor\">${esc(x.vendor)}</div></div></div>\n          <p>${esc(x.desc[LANG])}</p>\n          <div class=\"badges\">${x.types.map(y => `<span class=\"badge ${esc(y)}\">${t('badge.' + y)}</span>`).join('')}</div>\n          <div class=\"install\"><code>${esc(x.install)}</code><button data-copy-text=\"${esc(x.install)}\" title=\"${t('ui.copy')}\">${IC.copy}</button></div>\n          <div class=\"tool-acts\">\n            <a class=\"btn small\" href=\"${esc(x.url)}\" target=\"_blank\" rel=\"noopener\">${IC.download} ${t('tools.official')}</a>\n            ${x.cfg ? `<button class=\"btn small ghost cfg-btn\" data-cfg=\"${i}\">${t('tools.connect')}</button>` : ''}\n          </div>\n          ${x.cfg ? `<div class=\"cfg\" data-cfg-open=\"${i}\"><pre>${esc(withKey(x.cfg.code))}</pre></div>` : ''}\n        </div>`).join('')}\n      </div>\n    </div>`;\n    $$('.cfg-btn').forEach(b => b.addEventListener('click', () => {\n      const p = $(`[data-cfg-open=\"${b.dataset.cfg}\"]`);\n      if (p) p.classList.toggle('open');\n    }));\n  }\n\n  /* ---------- docs ---------- */\n  function viewDocs(app) {\n    const q = s => withKey(s);\n    const SEC = ['start', 'baseurl', 'endpoints', 'samples', 'smart', 'clients', 'build', 'free', 'errors', 'limits', 'faq'];\n    const baseBox = L => `<div class=\"hero-base docs-base\"><span class=\"lbl\">${esc(V1)}</span><button data-copy-text=\"${esc(V1)}\">${IC.copy} ${t('ui.copy')}</button></div>`;\n    const repoCard = L => `<div class=\"repo-card mono\" data-copy-text=\"${GITHUB_URL}\" title=\"${t('ui.clickCopy')}\">${IC.github}<span>${GITHUB_URL.replace('https://', '')}</span>${IC.copy}</div>`;\n    const blk = {\n      fa: {\n        start: [\n          '<p>سه قدم تا نخستین درخواست:</p>',\n          '<ol><li><b>کلید بگیرید</b> — کلید <code>sk-gp-…</code> را از مدیر همین سرویس بگیرید.</li>'\n          + '<li><b>آدرس پایه</b> را در اپلیکیشن یا ابزار توسعه بگذارید: <code>' + esc(V1) + '</code></li>'\n          + '<li><b>درخواست بزنید</b> — دقیقاً مثل OpenAI:</li></ol>',\n          codeBlock([{ label: 'curl', code: q('curl ORIGIN/v1/chat/completions \\\\\\n  -H \"Authorization: Bearer sk-gp-YOUR-KEY\" \\\\\\n  -H \"Content-Type: application/json\" \\\\\\n  -d \\'{\\n    \"model\": \"gpt-4o\",\\n    \"messages\": [{ \"role\": \"user\", \"content\": \"سلام! خودت را معرفی کن\" }]\\n  }\\'') }]),\n          '<div class=\"callout\"><span class=\"t\">تازه شروع می‌کنید؟</span><br/>نمونه‌کد کامل Python و Node.js و curl در بخش «نمونه‌کدها» همین صفحه آمده است.</div>',\n        ],\n        baseurl: [\n          '<p>آدرس پایهٔ همهٔ فراخوانی‌ها همین است و کلید را با هدر <code dir=\"ltr\">Authorization: Bearer</code> یا <code dir=\"ltr\">x-api-key</code> می‌فرستید:</p>',\n          baseBox('fa'),\n          codeBlock([{ label: 'هدرها', code: q('Authorization: Bearer sk-gp-YOUR-KEY\\n# یا\\nx-api-key: sk-gp-YOUR-KEY') }]),\n          '<div class=\"callout\"><span class=\"t\">نکته</span><br/>اگر از ابزار توسعهٔ رسمی OpenAI استفاده می‌کنید فقط <b>base_url</b> و <b>api_key</b> را عوض کنید؛ بقیهٔ قابلیت‌ها (پاسخ جریانی، ابزارها، تصویر و…) دست‌نخورده کار می‌کنند.</div>',\n        ],\n        endpoints: [\n          '<div class=\"tbl-scroll\"><table class=\"tbl\"><tr><th>متد</th><th>مسیر</th><th>توضیح</th></tr>'\n          + [['POST', '/v1/chat/completions', 'گفتگو — فرمت OpenAI (پشتیبانی پاسخ جریانی و ابزار)'],\n             ['GET', '/v1/models', 'فهرست مدل‌های موجود'],\n             ['POST', '/v1/embeddings', 'برداری‌سازی متن'],\n             ['POST', '/v1/images/generations', 'تولید تصویر'],\n             ['POST', '/v1/audio/speech', 'تبدیل متن به گفتار'],\n             ['POST', '/v1/audio/transcriptions', 'تبدیل گفتار به متن'],\n             ['POST', '/v1/responses', 'مسیر Responses (فرمت جدید OpenAI)'],\n             ['POST', '/v1/messages', 'فرمت Anthropic Messages'],\n             ['POST', '/v1beta/models/{m}:generateContent', 'فرمت بومی Gemini (+ استریم و شمارش توکن)'],\n             ['هر دو', '/openai/* · /anthropic/* · /gemini/*', 'پیشوند اختیاری برای تفکیک فرمت‌ها']]\n            .map(r => `<tr><td><b>${r[0]}</b></td><td><code>${esc(r[1])}</code></td><td>${r[2]}</td></tr>`).join('') + '</table></div>',\n        ],\n        samples: [\n          '<h3>گفتگوی ساده</h3>',\n          codeBlock([\n            { label: 'Python', code: q('from openai import OpenAI\\n\\nclient = OpenAI(base_url=\"ORIGIN/v1\", api_key=\"sk-gp-YOUR-KEY\")\\nresp = client.chat.completions.create(\\n    model=\"gpt-4o\",\\n    messages=[{\"role\": \"user\", \"content\": \"سلام! یک شعر کوتاه بگو\"}],\\n)\\nprint(resp.choices[0].message.content)') },\n            { label: 'Node.js', code: q('import OpenAI from \"openai\";\\n\\nconst client = new OpenAI({ baseURL: \"ORIGIN/v1\", apiKey: \"sk-gp-YOUR-KEY\" });\\nconst r = await client.chat.completions.create({\\n  model: \"gpt-4o\",\\n  messages: [{ role: \"user\", content: \"سلام! یک شعر کوتاه بگو\" }],\\n});\\nconsole.log(r.choices[0].message.content);') },\n            { label: 'curl', code: q('curl ORIGIN/v1/chat/completions \\\\\\n  -H \"Authorization: Bearer sk-gp-YOUR-KEY\" \\\\\\n  -H \"Content-Type: application/json\" \\\\\\n  -d \\'{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"سلام\"}]}\\'' ) },\n          ]),\n          '<h3>پاسخ جریانی (SSE)</h3>',\n          codeBlock([\n            { label: 'Python', code: q('stream = client.chat.completions.create(\\n    model=\"gpt-4o\",\\n    messages=[{\"role\": \"user\", \"content\": \"یک داستان کوتاه تعریف کن\"}],\\n    stream=True,\\n)\\nfor chunk in stream:\\n    delta = chunk.choices[0].delta.content or \"\"\\n    print(delta, end=\"\", flush=True)') },\n            { label: 'curl', code: q('curl -N ORIGIN/v1/chat/completions \\\\\\n  -H \"Authorization: Bearer sk-gp-YOUR-KEY\" \\\\\\n  -H \"Content-Type: application/json\" \\\\\\n  -d \\'{\"model\":\"gpt-4o\",\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"سلام\"}]}\\'' ) },\n          ]),\n          '<h3>با فرمت Anthropic</h3>',\n          codeBlock([\n            { label: 'Python', code: q('from anthropic import Anthropic\\n\\nclient = Anthropic(base_url=\"ORIGIN\", api_key=\"sk-gp-YOUR-KEY\")\\nmsg = client.messages.create(\\n    model=\"claude-sonnet-4-5\",\\n    max_tokens=512,\\n    messages=[{\"role\": \"user\", \"content\": \"سلام!\"}],\\n)\\nprint(msg.content[0].text)') },\n          ]),\n        ],\n        smart: [\n          '<p>مسیریاب هر درخواست را پیش از ارسال تحلیل می‌کند و اگر مدل درخواستی قابلیت لازم را نداشته باشد، در کسری از ثانیه مدل مناسبی را جایگزین می‌کند:</p>',\n          '<div class=\"tbl-scroll\"><table class=\"tbl\"><tr><th>وقتی درخواست…</th><th>مسیریاب خودکار…</th></tr>'\n          + [['در گفتگو <b>تصویر</b> دارد', 'مدل <b>بینایی</b> را (اگر مدل فعلی بینایی نداشته باشد) به کار می‌گیرد'],\n             ['ابزار <code>web_search</code> یا <code>web_search_options</code> دارد', 'مدل <b>جست‌وجوی وب</b> (مانند sonar / search-preview) را فعال می‌کند'],\n             ['<b>صدا</b> در پیام‌هاست یا خروجی صوتی می‌خواهد', 'مدل <b>گفتگوی صوتی</b> را انتخاب می‌کند'],\n             ['روی <code>/v1/embeddings</code> با مدل گفتگو صدا زده می‌شود', 'به بهترین مدل <b>برداری‌سازی</b> تعویض می‌شود']]\n            .map(r => `<tr><td>${r[0]}</td><td>${r[1]}</td></tr>`).join('') + '</table></div>',\n          '<p>هر تعویض در هدر پاسخ هم دیده می‌شود: <code dir=\"ltr\">X-API-Panel-Swap</code> و <code dir=\"ltr\">X-API-Panel-Swap-Reason</code>؛ و در گزارش‌های پنل با برچسب قابلیت ثبت می‌شود. این رفتار از تنظیمات پنل قابل خاموش‌کردن است.</p>',\n        ],\n        clients: [\n          '<p>هر ابزاری که OpenAI (یا Anthropic/Gemini) را می‌شناسد وصل می‌شود؛ فهرست کامل ابزارها به‌همراه تنظیمات دقیق هرکدام:</p>',\n          '<p style=\"margin-top:10px\"><a class=\"btn\" href=\"#/tools\">' + IC.term + ' صفحهٔ ابزارها و دستیارهای کدنویسی</a></p>',\n        ],\n        build: [\n          '<p>تمام سورس این پلتفرم متن‌باز است و در گیت‌هاب قرار دارد:</p>',\n          repoCard('fa'),\n          '<p>با این سورس می‌توانید دروازهٔ اختصاصی خودتان را بسازید — با دامنهٔ خودتان و مدل‌ها و کلیدهای خودتان:</p>',\n          '<h3>روش ابری — Cloudflare Workers (رایگان، بدون ترمینال)</h3>',\n          '<ol><li>در گیت‌هاب روی <b>Code → Download ZIP</b> بزنید و فایل <code>cloudflare/worker.js</code> را باز کنید (یا کل سورس را clone کنید).</li>'\n          + '<li>در پیشخوان Cloudflare یک <b>Worker</b> جدید بسازید و محتوای فایل را در ویرایشگر جای‌گذاری و ذخیره کنید.</li>'\n          + '<li>یک <b>پایگاه‌دادهٔ D1</b> بسازید و با نام <code>DB</code> به Worker متصل کنید؛ اتصال <code>AI</code> را هم برای مدل‌های رایگان Cloudflare اضافه کنید.</li>'\n          + '<li>دامنهٔ خود را در بخش <b>Custom Domains</b> وصل کنید.</li>'\n          + '<li>نشانی <code dir=\"ltr\">دامنه‌شما/#Admin</code> را باز کنید، رمز پنل را بسازید و سرویس‌ها و کلیدهایتان را اضافه کنید.</li></ol>',\n          '<h3>روش سرور/شخصی — Node.js (یک دستور)</h3>',\n          '<ol><li>پوشهٔ <code>node/</code> را روی سرور یا سیستم خودتان قرار دهید (نیازمند Node.js 22+).</li>'\n          + '<li>اجرای <code>node server.js</code> — سرویس روی درگاه ۸۷۸۷ بالا می‌آید (با متغیر محیطی <code>PORT</code> قابل تغییر است).</li>'\n          + '<li>همان پنل، همان API و همان سایت عمومی — روی زیرساخت خودتان.</li></ol>',\n          '<div class=\"callout\"><span class=\"t\">نکته</span><br/>هر دو نسخه دقیقاً یک موتور و یک پنل دارند؛ داده‌ها در نسخهٔ ابری در D1 و در نسخهٔ Node در یک فایل SQLite ذخیره می‌شوند.</div>',\n        ],\n        free: [\n          '<p>این دروازه بدون هیچ کلیدی هم کار می‌کند — دو نوع کانال رایگان دارد:</p>',\n          '<ul><li><b>مدل‌های بدون کلید (Pollinations)</b> — مانند <code>openai</code> و <code>openai-fast</code>؛ خودکار اضافه می‌شوند و از مسیر عمومی <code dir=\"ltr\">/api/playground/chat</code> هم قابل فراخوانی‌اند.</li>'\n          + '<li><b>Cloudflare Workers AI</b> — اگر اتصال <code>AI</code> را به Worker اضافه کنید، همهٔ مدل‌های <code dir=\"ltr\">@cf/…</code> (Llama، Gemma، Qwen، Whisper و…) خودکار به فهرست اضافه می‌شوند؛ داخل همان Worker اجرا می‌شوند و کلیدی نمی‌خواهند.</li></ul>',\n          '<p>مدیر سرویس می‌تواند این کانال‌ها را در پنل روشن/خاموش کند و برایشان وزن و اولویت تعیین کند.</p>',\n        ],\n        errors: [\n          '<div class=\"tbl-scroll\"><table class=\"tbl\"><tr><th>کد</th><th>معنی</th><th>چه کنم؟</th></tr>'\n          + [['401', 'کلید نامعتبر', 'کلید را دقیق کپی کنید یا کلید جدید بگیرید'],\n             ['402', 'سهمیهٔ دلاری کلید تمام شده', 'از مدیر بخواهید شارژ کند یا کلید دیگری بگیرید'],\n             ['403', 'کلید غیرفعال/منقضی است یا مدل مجاز نیست', 'مدل‌های مجاز همان کلید را در <a href=\"#/models\" style=\"color:var(--acc2)\">مدل‌ها</a> ببینید'],\n             ['404', 'مدل در هیچ کانال فعالی نیست', 'نام مدل را بررسی کنید (GET /v1/models)'],\n             ['429', 'محدودیت نرخ (RPM) یا سهمیهٔ درخواست', 'کمی صبر کنید و درخواست‌ها را کم‌تر و با فاصله بفرستید'],\n             ['500/502', 'خطای سرویس بالادست', 'معمولاً گذراست؛ مسیریاب خودش کانال بعدی را امتحان می‌کند']]\n            .map(r => `<tr><td><b>${r[0]}</b></td><td>${r[1]}</td><td>${r[2]}</td></tr>`).join('') + '</table></div>',\n        ],\n        limits: [\n          '<p>هر کلید می‌تواند این محدودیت‌ها را داشته باشد (از طرف مدیر سرویس تعیین می‌شود):</p>',\n          '<ul><li><b>سهمیهٔ دلاری (USD)</b> — مجموع هزینه بر پایهٔ قیمت هر مدل</li>'\n          + '<li><b>سهمیهٔ توکن و تعداد درخواست</b></li>'\n          + '<li><b>محدودیت نرخ (RPM)</b> — بیشینهٔ درخواست در دقیقه</li>'\n          + '<li><b>محدودیت مدل</b> — با الگو (مانند <code>claude-*</code>) یا نام دقیق</li></ul>',\n        ],\n        faq: [\n          '<ul><li><b>چه مدل‌هایی دارید؟</b> فهرست زنده با دسته‌بندی قابلیت‌ها در <a href=\"#/models\" style=\"color:var(--acc2)\">صفحهٔ مدل‌ها</a> یا با <code dir=\"ltr\">GET /v1/models</code>.</li>'\n          + '<li><b>پاسخ جریانی دارید؟</b> بله؛ استاندارد SSE مثل خود OpenAI.</li>'\n          + '<li><b>ابزار (function calling) و تصویر؟</b> بله؛ تبدیل قالب میان همهٔ پروتکل‌ها خودکار انجام می‌شود.</li>'\n          + '<li><b>اگر وسط کار به قابلیت جدیدی نیاز شود؟</b> مسیریاب خودش تشخیص می‌دهد و مدل مناسب را همان لحظه به کار می‌گیرد (بخش مسیریابی هوشمند).</li>'\n          + '<li><b>اپ‌هایی مثل ChatBox یا LibreChat؟</b> فقط آدرس پایه و کلید را در تنظیماتشان بگذارید — راهنمای هر اپ در <a href=\"#/tools\" style=\"color:var(--acc2)\">ابزارها</a>.</li>'\n          + '<li><b>روی سرور خودم هم می‌شود؟</b> بله؛ تمام سورس در <a href=\"' + GITHUB_URL + '\" target=\"_blank\" rel=\"noopener\" style=\"color:var(--acc2)\">گیت‌هاب</a> است و نسخهٔ Node.js با یک دستور اجرا می‌شود.</li></ul>',\n        ],\n      },\n      en: {\n        start: [\n          '<p>Three steps to your first request:</p>',\n          '<ol><li><b>Get a key</b> — ask this deployment\\'s admin for an <code>sk-gp-…</code> key.</li>'\n          + '<li><b>Set the base URL</b> in your app or SDK: <code>' + esc(V1) + '</code></li>'\n          + '<li><b>Make the request</b> — exactly like OpenAI:</li></ol>',\n          codeBlock([{ label: 'curl', code: q('curl ORIGIN/v1/chat/completions \\\\\\n  -H \"Authorization: Bearer sk-gp-YOUR-KEY\" \\\\\\n  -H \"Content-Type: application/json\" \\\\\\n  -d \\'{\\n    \"model\": \"gpt-4o\",\\n    \"messages\": [{ \"role\": \"user\", \"content\": \"Introduce yourself\" }]\\n  }\\'') }]),\n          '<div class=\"callout\"><span class=\"t\">Just getting started?</span><br/>Full Python, Node.js and curl samples are in the \"Sample code\" section below.</div>',\n        ],\n        baseurl: [\n          '<p>This is the base URL for every call; send the key with an <code dir=\"ltr\">Authorization: Bearer</code> or <code dir=\"ltr\">x-api-key</code> header:</p>',\n          baseBox('en'),\n          codeBlock([{ label: 'Headers', code: q('Authorization: Bearer sk-gp-YOUR-KEY\\n# or\\nx-api-key: sk-gp-YOUR-KEY') }]),\n          '<div class=\"callout\"><span class=\"t\">Note</span><br/>With the official OpenAI SDK you only change <b>base_url</b> and <b>api_key</b>; everything else (streaming, tools, images, …) keeps working untouched.</div>',\n        ],\n        endpoints: [\n          '<div class=\"tbl-scroll\"><table class=\"tbl\"><tr><th>Method</th><th>Path</th><th>Description</th></tr>'\n          + [['POST', '/v1/chat/completions', 'Chat — OpenAI format (streaming and tool use)'],\n             ['GET', '/v1/models', 'List available models'],\n             ['POST', '/v1/embeddings', 'Text embeddings'],\n             ['POST', '/v1/images/generations', 'Image generation'],\n             ['POST', '/v1/audio/speech', 'Text to speech'],\n             ['POST', '/v1/audio/transcriptions', 'Speech to text'],\n             ['POST', '/v1/responses', 'Responses endpoint (new OpenAI format)'],\n             ['POST', '/v1/messages', 'Anthropic Messages format'],\n             ['POST', '/v1beta/models/{m}:generateContent', 'Native Gemini format (+ stream and countTokens)'],\n             ['both', '/openai/* · /anthropic/* · /gemini/*', 'Optional prefixes to separate formats']]\n            .map(r => `<tr><td><b>${r[0]}</b></td><td><code>${esc(r[1])}</code></td><td>${r[2]}</td></tr>`).join('') + '</table></div>',\n        ],\n        samples: [\n          '<h3>Simple chat</h3>',\n          codeBlock([\n            { label: 'Python', code: q('from openai import OpenAI\\n\\nclient = OpenAI(base_url=\"ORIGIN/v1\", api_key=\"sk-gp-YOUR-KEY\")\\nresp = client.chat.completions.create(\\n    model=\"gpt-4o\",\\n    messages=[{\"role\": \"user\", \"content\": \"Tell me a short poem\"}],\\n)\\nprint(resp.choices[0].message.content)') },\n            { label: 'Node.js', code: q('import OpenAI from \"openai\";\\n\\nconst client = new OpenAI({ baseURL: \"ORIGIN/v1\", apiKey: \"sk-gp-YOUR-KEY\" });\\nconst r = await client.chat.completions.create({\\n  model: \"gpt-4o\",\\n  messages: [{ role: \"user\", content: \"Tell me a short poem\" }],\\n});\\nconsole.log(r.choices[0].message.content);') },\n            { label: 'curl', code: q('curl ORIGIN/v1/chat/completions \\\\\\n  -H \"Authorization: Bearer sk-gp-YOUR-KEY\" \\\\\\n  -H \"Content-Type: application/json\" \\\\\\n  -d \\'{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"Hi\"}]}\\'' ) },\n          ]),\n          '<h3>Streaming (SSE)</h3>',\n          codeBlock([\n            { label: 'Python', code: q('stream = client.chat.completions.create(\\n    model=\"gpt-4o\",\\n    messages=[{\"role\": \"user\", \"content\": \"Tell me a short story\"}],\\n    stream=True,\\n)\\nfor chunk in stream:\\n    delta = chunk.choices[0].delta.content or \"\"\\n    print(delta, end=\"\", flush=True)') },\n            { label: 'curl', code: q('curl -N ORIGIN/v1/chat/completions \\\\\\n  -H \"Authorization: Bearer sk-gp-YOUR-KEY\" \\\\\\n  -H \"Content-Type: application/json\" \\\\\\n  -d \\'{\"model\":\"gpt-4o\",\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"Hi\"}]}\\'' ) },\n          ]),\n          '<h3>Anthropic format</h3>',\n          codeBlock([\n            { label: 'Python', code: q('from anthropic import Anthropic\\n\\nclient = Anthropic(base_url=\"ORIGIN\", api_key=\"sk-gp-YOUR-KEY\")\\nmsg = client.messages.create(\\n    model=\"claude-sonnet-4-5\",\\n    max_tokens=512,\\n    messages=[{\"role\": \"user\", \"content\": \"Hello!\"}],\\n)\\nprint(msg.content[0].text)') },\n          ]),\n        ],\n        smart: [\n          '<p>The router inspects every request before sending it and, if the requested model lacks a needed capability, swaps in a suitable one within a fraction of a second:</p>',\n          '<div class=\"tbl-scroll\"><table class=\"tbl\"><tr><th>When the request…</th><th>The router automatically…</th></tr>'\n          + [['contains an <b>image</b> in the chat', 'brings in a <b>vision</b> model (if the current one has none)'],\n             ['has a <code>web_search</code> tool or <code>web_search_options</code>', 'activates a <b>web search</b> model (e.g. sonar / search-preview)'],\n             ['carries <b>audio</b> or asks for audio output', 'selects a <b>voice chat</b> model'],\n             ['hits <code>/v1/embeddings</code> with a chat model', 'switches to the best <b>embedding</b> model']]\n            .map(r => `<tr><td>${r[0]}</td><td>${r[1]}</td></tr>`).join('') + '</table></div>',\n          '<p>Every swap is visible in the response headers <code dir=\"ltr\">X-API-Panel-Swap</code> and <code dir=\"ltr\">X-API-Panel-Swap-Reason</code>, and is tagged in the panel logs. This behavior can be turned off in the panel settings.</p>',\n        ],\n        clients: [\n          '<p>Any tool that speaks OpenAI (or Anthropic/Gemini) plugs right in; the full list with exact settings for each one:</p>',\n          '<p style=\"margin-top:10px\"><a class=\"btn\" href=\"#/tools\">' + IC.term + ' Tools & coding agents</a></p>',\n        ],\n        build: [\n          '<p>The whole platform is open source and lives on GitHub:</p>',\n          repoCard('en'),\n          '<p>Use the source to build your own gateway — your domain, your models, your keys:</p>',\n          '<h3>Cloud route — Cloudflare Workers (free, no terminal)</h3>',\n          '<ol><li>On GitHub click <b>Code → Download ZIP</b> and open <code>cloudflare/worker.js</code> (or clone the repo).</li>'\n          + '<li>In the Cloudflare dashboard create a new <b>Worker</b>, paste the file contents and save.</li>'\n          + '<li>Create a <b>D1 database</b> and bind it to the Worker as <code>DB</code>; also add the <code>AI</code> binding for the free Cloudflare models.</li>'\n          + '<li>Attach your domain under <b>Custom Domains</b>.</li>'\n          + '<li>Open <code dir=\"ltr\">your-domain/#Admin</code>, set the panel password, then add your providers and keys.</li></ol>',\n          '<h3>Server route — Node.js (one command)</h3>',\n          '<ol><li>Copy the <code>node/</code> folder to your server or machine (requires Node.js 22+).</li>'\n          + '<li>Run <code>node server.js</code> — the service starts on port 8787 (change it with the <code>PORT</code> env var).</li>'\n          + '<li>Same panel, same API, same public site — on your own infrastructure.</li></ol>',\n          '<div class=\"callout\"><span class=\"t\">Note</span><br/>Both versions share the exact same engine and panel; the cloud one stores data in D1, the Node one in a single SQLite file.</div>',\n        ],\n        free: [\n          '<p>The gateway works without any key too — it has two kinds of free channels:</p>',\n          '<ul><li><b>Keyless models (Pollinations)</b> — like <code>openai</code> and <code>openai-fast</code>; added automatically and also callable via the public <code dir=\"ltr\">/api/playground/chat</code> route.</li>'\n          + '<li><b>Cloudflare Workers AI</b> — add the <code>AI</code> binding to your Worker and every <code dir=\"ltr\">@cf/…</code> model (Llama, Gemma, Qwen, Whisper, …) joins the list automatically; they run inside the same Worker and need no key.</li></ul>',\n          '<p>The admin can toggle these channels in the panel and set their weight and priority.</p>',\n        ],\n        errors: [\n          '<div class=\"tbl-scroll\"><table class=\"tbl\"><tr><th>Code</th><th>Meaning</th><th>What to do</th></tr>'\n          + [['401', 'Invalid key', 'Copy the key carefully or get a new one'],\n             ['402', 'Key dollar quota exhausted', 'Ask the admin to top it up, or get another key'],\n             ['403', 'Key disabled/expired or model not allowed', 'Check the allowed models for your key on the <a href=\"#/models\" style=\"color:var(--acc2)\">Models</a> page'],\n             ['404', 'Model not on any active channel', 'Check the model name (GET /v1/models)'],\n             ['429', 'Rate limit (RPM) or request quota', 'Wait a bit and send fewer, spaced-out requests'],\n             ['500/502', 'Upstream service error', 'Usually transient; the router tries the next channel itself']]\n            .map(r => `<tr><td><b>${r[0]}</b></td><td>${r[1]}</td><td>${r[2]}</td></tr>`).join('') + '</table></div>',\n        ],\n        limits: [\n          '<p>Every key can carry these limits (set by the service admin):</p>',\n          '<ul><li><b>Dollar quota (USD)</b> — total spend based on each model\\'s price</li>'\n          + '<li><b>Token and request-count quotas</b></li>'\n          + '<li><b>Rate limit (RPM)</b> — max requests per minute</li>'\n          + '<li><b>Model restriction</b> — by pattern (e.g. <code>claude-*</code>) or exact name</li></ul>',\n        ],\n        faq: [\n          '<ul><li><b>Which models are available?</b> The live list grouped by capability is on the <a href=\"#/models\" style=\"color:var(--acc2)\">Models</a> page, or call <code dir=\"ltr\">GET /v1/models</code>.</li>'\n          + '<li><b>Is streaming supported?</b> Yes; standard SSE just like OpenAI.</li>'\n          + '<li><b>Function calling and images?</b> Yes; format conversion between all protocols is automatic.</li>'\n          + '<li><b>What if a new capability is needed mid-conversation?</b> The router detects it and brings in the right model on the spot (see Smart routing).</li>'\n          + '<li><b>Apps like ChatBox or LibreChat?</b> Just set the base URL and key in their settings — each app\\'s guide is on the <a href=\"#/tools\" style=\"color:var(--acc2)\">Tools</a> page.</li>'\n          + '<li><b>Can I run it on my own server?</b> Yes; the full source is on <a href=\"' + GITHUB_URL + '\" target=\"_blank\" rel=\"noopener\" style=\"color:var(--acc2)\">GitHub</a> and the Node.js version runs with one command.</li></ul>',\n        ],\n      },\n    };\n\n    app.innerHTML = `<div class=\"wrap fade-in\">\n      <div class=\"sec-head\"><div class=\"sec-title\"><span class=\"hash\">#</span> ${t('docs.title')}</div>\n        <div class=\"sec-sub\">${t('docs.sub')}</div></div>\n\n      <div class=\"docs-layout\">\n        <nav class=\"docs-toc\" id=\"toc\">\n          ${SEC.map(id => `<a href=\"#doc-${id}\" data-toc=\"${id}\">${t('docs.sec.' + id)}</a>`).join('')}\n        </nav>\n\n        <div class=\"docs-body\">\n          <div class=\"keybox\">\n            <label>${IC.key} ${t('docs.key')}</label>\n            <input id=\"myKey\" placeholder=\"sk-gp-…\" value=\"${esc(store.get('key'))}\" spellcheck=\"false\" />\n          </div>\n\n          ${SEC.map((id, i) => `<div class=\"doc-sec\" id=\"doc-${id}\"><h2><span class=\"n\">${nBadge(i + 1)}</span> ${t('docs.sec.' + id)}</h2>${blk[LANG][id].join('')}</div>`).join('')}\n        </div>\n      </div>\n    </div>`;\n\n    $('#myKey').addEventListener('input', e => {\n      store.set('key', e.target.value.trim());\n      viewDocs(app); /* re-render so all samples pick the new key */\n      const el = $('#myKey'); el.focus(); el.setSelectionRange(el.value.length, el.value.length);\n    });\n\n    /* toc active state on scroll */\n    const sections = $$('.doc-sec');\n    const links = $$('#toc a');\n    const io = new IntersectionObserver(es => {\n      es.forEach(e => { if (e.isIntersecting) links.forEach(l => l.classList.toggle('on', l.dataset.toc === e.target.id.replace('doc-', ''))); });\n    }, { rootMargin: '-20% 0px -70% 0px' });\n    sections.forEach(s => io.observe(s));\n  }\n\n  /* ================= router ================= */\n  const ROUTES = {\n    '': { view: viewHome, title: 'title.home' },\n    'models': { view: viewModels, title: 'title.models' },\n    'docs': { view: viewDocs, title: 'title.docs' },\n    'tools': { view: viewTools, title: 'title.tools' },\n  };\n\n  function route() {\n    if (statusTimer) { clearInterval(statusTimer); statusTimer = null; }\n    /* admin entrance: #Admin / #admin / #/admin → admin SPA (path /admin stays too) */\n    if (/^#\\/?admin$/i.test(location.hash)) { location.replace('/admin'); return; }\n    let raw = (location.hash || '#/').replace(/^#\\/?/, '').split('?')[0].replace(/\\/+$/, '');\n    /* old bookmarks (playground / leaderboard) land on the docs */\n    if (raw === 'playground' || raw === 'leaderboard') { location.replace('#/docs'); return; }\n    /* deep links like #doc-build jump straight to the docs section */\n    if (raw.startsWith('doc-')) {\n      const target = document.getElementById(raw);\n      if (target) { target.scrollIntoView({ behavior: 'smooth', block: 'start' }); return; }\n    }\n    const r = ROUTES[raw] || ROUTES[''];\n    document.title = t(r.title) + ' — API Router';\n    $$('#nav a').forEach(a => a.classList.toggle('on', a.dataset.route === raw));\n    const app = $('#app');\n    window.scrollTo(0, 0);\n    r.view(app);\n    if (raw.startsWith('doc-')) {\n      const target = document.getElementById(raw);\n      if (target) target.scrollIntoView({ block: 'start' });\n    }\n  }\n\n  /* ================= global interactions ================= */\n  function flash(btn) {\n    const old = btn.innerHTML;\n    btn.innerHTML = t('ui.copied'); btn.classList.add('done');\n    setTimeout(() => { btn.innerHTML = old; btn.classList.remove('done'); }, 1200);\n  }\n  document.addEventListener('click', e => {\n    const cp = e.target.closest('[data-copy-text]');\n    if (cp) {\n      const txt = cp.dataset.copyText;\n      (navigator.clipboard ? navigator.clipboard.writeText(txt) : Promise.reject())\n        .then(() => flash(cp)).catch(() => {\n          const ta = document.createElement('textarea'); ta.value = txt; document.body.appendChild(ta);\n          ta.select(); document.execCommand('copy'); ta.remove(); flash(cp);\n        });\n      return;\n    }\n    const cb = e.target.closest('[data-copy]');\n    if (cb) {\n      const pre = cb.parentElement.querySelector('pre');\n      const txt = pre ? pre.textContent : '';\n      (navigator.clipboard ? navigator.clipboard.writeText(txt) : Promise.reject())\n        .then(() => flash(cb)).catch(() => {\n          const ta = document.createElement('textarea'); ta.value = txt; document.body.appendChild(ta);\n          ta.select(); document.execCommand('copy'); ta.remove(); flash(cb);\n        });\n      return;\n    }\n    const tab = e.target.closest('[data-ct]');\n    if (tab) {\n      const id = tab.dataset.ct, i = Number(tab.dataset.i);\n      $$(`[data-ct=\"${id}\"]`).forEach(b => b.classList.toggle('on', b === tab));\n      $$(`[data-pane=\"${id}\"]`).forEach((p, j) => { p.style.display = j === i ? '' : 'none'; });\n    }\n  });\n\n  /* language toggle + back-to-top */\n  const lb = $('#langBtn');\n  if (lb) lb.addEventListener('click', () => {\n    LANG = LANG === 'fa' ? 'en' : 'fa';\n    store.set('lang', LANG);\n    applyLang(true);\n  });\n  const tb = $('#topBtn');\n  if (tb) tb.addEventListener('click', () => window.scrollTo({ top: 0, behavior: 'smooth' }));\n  window.addEventListener('scroll', () => {\n    if (tb) tb.classList.toggle('show', window.scrollY > 600);\n  }, { passive: true });\n\n  window.addEventListener('hashchange', route);\n  applyLang(false);\n  route();\n  getStats().then(s => {\n    if (s && s.version) { const el = $('#footVer'); if (el) el.textContent = 'v' + s.version; }\n  });\n})();\n\n})();",
  favicon: "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 64 64\"><defs><linearGradient id=\"lg\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"#6D4CFF\"/><stop offset=\"1\" stop-color=\"#22D3EE\"/></linearGradient></defs><rect x=\"2\" y=\"2\" width=\"60\" height=\"60\" rx=\"15\" fill=\"url(#lg)\"/><path fill=\"#fff\" fill-rule=\"evenodd\" d=\"M23 21.6 32.2 26.9v10.6L23 42.8l-9.2-5.3V26.9L23 21.6Zm0 3.7a6.7 6.7 0 1 0 0 13.4 6.7 6.7 0 0 0 0-13.4Z\"/><rect x=\"30\" y=\"29.4\" width=\"23\" height=\"5.2\" rx=\"2.6\" fill=\"#fff\"/><rect x=\"43.5\" y=\"34.6\" width=\"3.4\" height=\"8.2\" rx=\"1.7\" fill=\"#fff\"/><rect x=\"37.4\" y=\"34.6\" width=\"3.4\" height=\"5.6\" rx=\"1.7\" fill=\"#fff\"/><path fill=\"#fff\" d=\"m46.5 9.5 1.5 3.9 3.9 1.5-3.9 1.5-1.5 3.9-1.5-3.9-3.9-1.5 3.9-1.5 1.5-3.9Z\"/></svg>",
};
const FONT_VAZIR = bytesFromB64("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");
const FONT_JBMONO = bytesFromB64("d09GMgABAAAAAJ3UABQAAAABfDgAAJ1eAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGoFfG4dOHIGacj9IVkFSiUwGYD9TVEFUgWInJgCFIi9qEQgKgdw4gawuC4YWADCCojABNgIkA4waBCAFiUwHowwMB1u3X3GC6aZjD165bQA/5feRJ7EK5KabcjtIaXvmyAJ27AXYOIA2Nl6c/f//eUlFjkrrJK3ZxsGPe0vJiQjkUtZVnoqpDZk2jITW1o6lySayOlsmsTuc7x7N+YLeweTE5EQKOul1EKTJpAnWK4MLsRcl7bXlKtx/uM/FDpQILw/Vx+Z727G1y+Ojue5TfpDHCTmX7myGnztttzQa90eGEX/4yR1NWGhKKEKKDNIhTUSJg27w+0IgVhWmy/s/QBMhM7ppeJsVbfMfW+mooSNQ/QePQ//wOSf52+lqLusAuwX/YpIyLMfTSvh/+Dbt3DeDDXhIvMSMujpdN/tS/6v6+v/o9b07+fLpBQ3gJBMM9deshVKtWFVbbbunx8/T3N79WxVjazbGYHNElCBgA0YTJmAmJZhgN7SBUYXZhFGUIOy2u+FJN/+h8CGgVAFRgQyySSBrXi53GZdNjiOBcIwAiUBYMlRctKJ1zO/EsUCt/+OYfEcdqwPnV+uodFHdOLsWzKBmOT5nZj1rxYpITlJrredaScVasWLdbxrEiieDWCvWipXZT0SsBBERa8W6g5hPPNcG1zykQYL72SUNYoOE7C9iRSRIEAkiYq37iYiYe1OtvgpAIRQJgpRI2bLbdqcNMd32eP3vmYQ2pNPhn/495DDJE+zpcQc5UIESwf8j9+zc9xGDPE0LKP3SFri1Ff/Pc7J3/86Z8CgMPEl8SaypNZhT/1XIIO1rujUF3NY8ADodPtwuc5XHl/uHG1PfoBBy05BlkGxLtmWCJG3zfzm1/pFGMMbGCpAKagoEdzzStYfLCRB21/Im8mvk2gpIsv8IZwIAnKiKYmfM62gQgHG1kMM9KC6taSrrqtQDh+64SAMSakpNOLVjY3ZUWETn1ppKXCiWqrg1/f9r7cv3mmjwAy/RIU4qQkXYKNc9M3/3wio+ChUpAHZXMSYK+H+d/nsl6AajAojShejG7eHfepY9J/Oaec6yZuBa+o9koGvxKV9VfeVF3ZvL+jI1uJN0dpKZWeAPxOdbZGcWjsf/7gA01IEGQ1uyVYIShL//vc63eyXDzD1PxvD0i9Bniy7wQLY+WPoYYkdqrFZugYJc7XK1PH2oAEAWddmiGiU5hsAlDvSBafphTwFo0KnfiyTYIIoASYAoAiNsk2InsdP+Xa6V6dfttukRrv9pqctUSn3dl9ccpzjFSfffW6qV/geS0qfk8gKeKU/D3gOaE5wTc+WSrD3uMz1//+5md/8GyEYDlJogLTYgedSkLLsByjIA2S6iAdAESXlJ+pKP49RcRwOUZyBKswtJVg19zXFqZ8/ziLY2iGayCTfcDbIJJwn2PrJ8k2izeIN0g2T9TzPLFPgNaF8PCBk7V7N3mYwNL3Yt71MfZB/dwM5wupuLHYDcOc+zPna9c0YkR2bIlaec5SahQikN5D+uZTbZt1MgTsuqwnyZOls1uJSdAoGrbB2iJNQVig9QAqmz9vy+Zc1OPFL2h8PI3X1YMXTYmrhDiqF/1YW53lO4EP0ZA1hcFBIZjZAYAfTyQ2dzLSMftsTpFuk7VkIfY3mErJDsMCaUWxITwf3oo8jRh8gSgpTz3ap6nvZy2qWRppDCLyGEECS9OfO3+5wEawoZGoHdbIphcZHiCCF89fDfQv/V547d9dKG4LrRL25iGJRFWcTyvOi3lLYsZ4vAxAkVJUHW7/1v2k/rHxq39DdJt2JHQEFBJQpm727+4xWLWquISBEPmA5NpKopuC18fObc/Rlr/vBY2+1+/27HVUlKSkqKgID4NLbbQziknP9RdRNEPhFEeDQQTZqIrH7AAEfAEHpgFCMwhhuYxgvMEAGWigErZIH18sBGFeCII8RJJ0kLCTFaTI7RcqkYbXEco13OhSOgOwdoDWpAmgMYoENuljrjAELHiZYLCI7/EAFh7/UegD52kQCPGu3YgLfeTm0r7kKK2nABvvSoW35qQBNirlh4EDlrdvt7gB2GCEuP3sOERwvbsRJdKD5CW7OwUEuN2W4uK5Hcejh242NXn5ZHtRQ5l1iGTCXxSY5gZDFzySa3ruGzzD9A+zU86HnYH81pNAgyrzy+W/jsjGMOBnqkPWcEwRZYVDwraEk0VSeMm7h0kX2e63B6Z3nlGMs10Z4ZtW13J6XtQvU+oRyXGi+rTUu30Sba1gplJO/3dV4QWHI6PO656ASyiRPhDL4WqIFAn8qUVAkbu99IvJGKjxJB1GMUO9iDEiqYYYEXfnDgsXh2iTbwWWIdqhj5Uy+YEXwEH8T7NHeDWVfoRf8hxoct6Y7LKC3XtFgqgGGhbBwjpoVfCUbvSUhOIwJVDHrOODudQU6f01tN+bUs6/+y98o8rLpeiaH2uNdx8BVwueM1/57r3f75d6JAuy8+maHV2+K5MurR/JnmEzSphp+FWgYsb3dYVWxaQIq4YvkbLz5CxEjKk69QsVIZVWrUa5LVSjsdddVdL/0cUdMxMLNxcPEKCuOIouKSMvKKKm4IBIeGR8bEJ6akZebkF5ZUVNfWN7a0d/f2D41NTs8tLq9ubO8fnZxdXN8+Pr99/vyDPRcgR36FFFFMSclSTZCGioGJjYtPKIeEjIKKhg4Ehth3SElNS8/IzMrOyc3LLyiM05cmuwpckPOx856zzxlwOp0RhPocJxx7hOlVAewP7Xfss+2V9jG2X22wjY3dxk5gVZjb+tB6x/qZtcBqJ/8zy2PLFQtmUbBf5k/MR8y7zKmmv01TTJXoj+hj9N6T/yE6Da1BfkcGw8t7NTIdSUH+ZRwbFxlnwuOPh4ctwQSsgLmGY4YthhXQU+gOFIaIz7T+vH5HeOF6le5b3Sc6SCf6w9Ke1R6ClzeiZWqOaNZqRqi79ju11GE1waJUQ6pXqkWqRuWQ8rHynpJQIjBXsVuxVv6n/NWnJZ8tbxySwyL7XfatbJmsRfql9KzULhVJzksOGCxN7Mb3UsT8e92/otd5T/A4vMd29872kHgw3BOX0K/WheaOkrfd2fTrx/Xi21rVqwJy00t5yXMvtIvC+fd8Nkfm5ZnqTDONpvS0OgUnqum992jMjOGRbuwcIsPyzagL9SYxp5aUOK9v95Xe3Ku/OHkmjz2lSWq6XtforJ0uHh3gcPgr12FSa368FsvTzZphE228DU8nsC/U2RquoVqifVodVspKdsm9B5rvZbn0lY79YzEr+r+Ewlfc+xLLJ3m3mYYc+pHOjrMcT6xQufm/TAtp1i9TmoLJYbLnFCq08sNicxYlRHKFbH8cj8MxXdoZBSNnBEj2f4mF/tBOS3zKz7mDa1mLlRjMxDY1NP1PeVRmoxPVkMT3NygCEZHw8y1fX9waJ5KHIXAqY5QfdPjdvWSnkSwuu1YumOT09YnZOS1hPvH1KI5cT3jlYz/prpAhRAD7LdXmND4omCvUHRWecyI8LYelyq/2TXgrnT7YB+D/C5UzfgJHXvnsZjtSnAvODvt5VKBd6KBzEQU8hMuVcG6XS0EMP5cXx2e7fskAsP3ciy/beYQ6W9FLAP+wUcPjlCJNtHq9Aq0MWuZSKNHSUNpWaDdPE6ctNuDHp94x8xsx9ov115disQKFllhqmeXhHWVQM/ABnsaWdkz1OSA1Gi1JgX0TBwRX5Qi+3fyEsdwxdw4jYQxX958/Iysnr6ColOWuXNZxGxfDiY21yrNiUQo01A2Xd6RgoeZ+09lGHdiyRqn6dZyyByMtuwxCUqsuNaiapKcXAP58fGOWeexKVW8NvN8KO/42+xOH+plXIS6Gwfy+YvlfDf3/gG91yRoqAGBGr7cXob/ciitJ/p7kl/9zFIjpJwGua40nwA3sqvzZ7uhg7hOEE6Jn2/15BdBfrbDmZ76/O/8cPbkEwHBnbmL//Fl+DFVB9Muc2/A/h61oApjYEqefeCX4AFj1O6AH1B8nKbDAn1amZXU0+kFutG6U+kGOj3bSQPenH2t7MbvwocKz1a5GXDRdof0yMcJ22f4LsS12yQa6FX58F4nRH6usEwVmItIHUqcdx/pDyOLYMdAx7aSxXj/1eLqRHzkQWIACMC/F59/a8ql9W0by+9wg9Yb4yThBUXGhlL2z7Dbw6Xb58SljlfpThQ2I9Qbn5Qsr9/Ug6gXRHqdRQ0yn8ZOmjun+o7dKAAOxxUMgFnzUA+Hr86ADjByuKYGI34zBrjD99a12I6wwbg7dEG5Y16hvoja6kgY60k9y7pXpr47eHiOZxcriIiv1++pS+qFZfT3Zv3H+v6tUvPiy28AwDGjaNp3gf7VtRZ2gF7Et1pO15se3OWYl1/Ppo4DAG90sDmKJVVQfRCuqp4G+4kfc6Ww2qvQ72AaGBdD1ifLl0e0uTqa6uNwM55eQH270zRR690w9GCkDWV/CqYX8rBHSlB2rcPFlhS2Qsml8ctNs7G5zD7WBZGNjqCdLyo9vlGhzhS2QtBErreDYVrRqBfFGURhi+nt21KJpS8UtEMGEh9JtlGGfgJumRilHu6mzflkqg4f7nJdWxpP43M8YwdtSHBPFr2AG+01NpwjLtzVeRbAxVh8NQZ3Kjq/apt0VzGCpYSp5mKJlQHkwLdLAENPh7SQ6N+2paAadTigj0ZCFUYGipuKQjUais54iZUHoPtnEf8eTyONnjSBYPEjBqdAO7JvyCSn0xJZppcBXsYzqyXhox5c+tKNCO7BqMEAMNVh0KAbmIpoMMX3ajlKbdlZsB1omSBZVCSEXmCamKBJGqeisz0ohkLM/VUWdCTlaqv/7EdOx6EPrQ6v+smRUNCDWjGQaIWY7TNUI0MWhV08GkafhjN+MzaK3lILfVtULYTFXYJPMZz4d+NS3nxnqgNU9/5kQRshWQxufRpTIJM2rloe1b/ZR8RQRu1/opwjFvdpA5/aNvUQJjioWAZkLpbgLjt1m+i5Ycesb6Ch2/NbcIG09xSXRKjDrnPS2oSs+5mGWzBajPX7MjLPeK7XDTPHGh+iVzIgEOunpzi7FhVPsGDH24ZIyprrdMkhBL0NtuCyPTd7P/4VSIjNGvfJF7xsmSDJCbdMWB/5nBrjS+oVgRPzs0muxvqOWtRPN+PAsG8fuplyW2A/pcdYfZFHzM46PgBvJPPjbACRb8zANfNqyL81wu2o36zS5U2GKd/LJFlyBnXFPxs2BWfo0xvcznfUNqRHvgP1taTmJJ70GfpZtYpdjSTSr4gyv3OQpcZlBCu9D5ZNdmAs1c+rQKqXwcu0/JouEgLQIy7d7dBcO03n5jAB4c00e+y8WSbwb4RE3LxLJ+K4NY4+xkuWbZGk/LvCkN44zX954VAu44g6eF5OlcawXrbiD5cQc/qKd6XToe6rFc39/2Tz0eNIz4f+CFvSAuK54B7aGJBz3ZHxa20AVXp381LiD6viq6qyXSVW4mxZPrjzprvIletIy0Gg6/Aw4j7kWHy0ailzY8uOdO4piptVZfyiVY04uHrvypDnsS/RYz1CFpDjHeTYyOC5ganG9bGsySsujfaEN+/T6RwSAHtL6kHJMbTMvOl5ZPhiSpBh5mvrxD7AppLFYLC8rYNzfTJCzXk4ChwbIZEYeiXjIxllPkxK4x/aR+FtI2BLpE75vQGzuX16BfuTvxV8Fk1Jrk6EtB0V4K1moqBBQZB58oAClzDHdYcNtvIA0nj2IsWoQo6KrQkDPxy1nQNeyJFKsbyqGG3oDCGst+eY9Fgfaez7VJyDsqIKvQvItgdqNI/c1EMHzBUaqUasUxOd2nfU+qQDqThx6j/VKSu9LNDQcVKAsKzPRfUUbAcUywzb5eIrtsKp89NO3DP5rKGV/5nhTZHNmbgOf7p1vDpoMUil/vboK6FOcNDChEx4H6MNmAMmNj+Q49GflojezUbUSolu1BNpQ5VOZHleTScbbGG7vC1vyBd5srwprRtdZn5eyIJu8ccvoleQbCTu4NaNJFWuoBZmIm/E1kIH7PrYlI4Okx3u8jJUOrQtj3BbkBEmlUMaNlAEmKVQQY21ESbOhQIJbSqAACjyjwtiurxDWzUXXwJNW1JeoO81QhWytnFEIq45tu9ZfAKXt24jrdUadbwRkvMXqrLujLSCxMnijfqAhviVIYLP+5gyXEZbPzGYnbMy2d4a9mLdHbuzLGBiBKW5h4lJoasdfMCcWKm+g3Et7bS8rwbLEXj/qssdXAWvfPS2IWTPO7nkB8Kxe8BEh0BZEtNs+XdqYvsQXOAfbxjGRtkI+1k5cmK9mBF243sMCjtbqCDrjVa+zrqgt6MSajXPrsaFmbdKXaC47CDetvAoibLEz0EAd2LtlBxVaao97rQ4t1+2CFzumnCBJF/TYETPAjN0KUsyMuHhpKNoEsr2sNOMpWmfwMHYaqlZMzbgoHscrTW98aYvAl+tMzC6F+CNT3jnGjKAZl/7WTt2CJuwA49TCtTtDrTqoFLfWiN7SD3VnNAlH8AeXAKYFP/NAQecnkomUldh/dpxyDRhkhV9FIDXHqRb9woWZkVQO+hkv4DAWcdQPIApbyyvBTBIdTq7yIuMIvwbx3AwojUZoBN+wxTGK/MwDSI9HlnZkmGRsj9ItuvP7z47A9M8YQHKLUxl4tyF0oKJR0N8AP9LAdBCYMuUmRDSNq4D/HrnRzo9kfAR1WA8gg37mQTOK0llPbjp+krS0TvGywgaanFFD+bnprLvqHPUZDRrVu4aYzusbqgAs+iWoafWmoVGaLE4fsZzZLKg+ouGMM6dCQilpM0tDYIf3jUy7ad9Q9+H4t63PoV+u3+Cg91hMtj5U71DvMXy89uqEBkF/VekH8XkKJcJxqkVvMI9yCctBr+PcHme9QuoVSj5vbV6pZEggjhdG1X5JAFw4G+pQngeKHiTr/Sn4SS5q5qAXmBFblNRzFE8Yp1r3YIqMXr74XzXeBM6wmEe+7gcAni4vsHZkqCcYCUzuBnBpCFCMwhZj6DBO/rqduoZNLD+uxW4sDLtGCugRJp+V8+oRhkCUYKeBwnl9N87EncU3uq79NZwPc8KEyOSe4qEg2hzRDwX5hlyXVqFmMYfqyWrgx+fi3brD6oGv6GAPlWcXnZwR3MeIQmVGHW8E9+K4PM7uoQE8cw3Kw8tntwMytIgEHttBBjlKJpALryBeCt8mVM0p7kiCYJrMSrfj8DGMzTTqNvrPvJycyZT6toQTM14GKhF+DU6HRJ8ziYtuYgjbxKJuokdjokmI6Ly+mShMZmY/ua9oV6NfYlNChK5jYKIXGTGia+MBNIJWtNU19EQmysvHC50KcszJokCSHYQdL7JNoH+sL5nf4M8aQyH3GT5J2EVXoHyQ65wk9NDlqBBd5vIkrpu8dDtOac35PXyAZ/WSnBlt+UDQQspWLoFzNuSQE7rStTXuNgnCJG+qY9AF9E2EIVN76XzsX42zHpE6j9DEG2tYrxSqJNCJ9fVbxQz3v4NYG6IQEu9Mi/G+obPoNUizKqazsZfV2QWps+Dld6fBGJAlXvCzUOqMBudcutfkWN0/wAMmFdNpyFObstVpcNM4pUhXh1Kq9wBldCf3zWTYsU7BgZB1g5M5TrXoJCSc2UQOOhGlYhjLOuo4WJWt5ZXYsYRxrjRG3dz80UTR0U/s3nzUNW+ClX/GMBEQxSk4EFztzMjuoMPodJZO1SHQHrNXtAA9Y/h47dE3Gmy1oYYja1cJmjKVkarRtmylVNWgy7GSNCzfIb5RcTH29q0/FBLD7xSVwme5XlcKauSQgQ5rG1yMgcAaDyoHUjH5aVt+EnSb51U5yEHMt+vJZNNzvl6WeXAefb1ip1hlrUG2LXJlJPBroFI0CRCFycVUMm6CTdDmLFWCnBQJHb5eKZv4EhG8A92ftaBV8H9jQrhZoxPDMCFZYD87BdsuWz3tR0PL2TPuBwD2hb8Z0GGztNqLDGX4PEhPgZn0zD34PGUhFAgvJyRsdRKIM9QpZOC+OTnjmIN2o3bbjKp2IQOYPZseGfbTISByOrS9tMUAY677ujzOArQFv8v9tl4hU8mel+4DRi5EO1CNHyRVYOavfyQEiBx3GivckTx5nrJoCtsuyTTO9uopdWo1p5DvksCnSokUH3DmNMi3hqCBkGIn9DTF0jZUWtBnJhnQ1nEl14bZ5ExtRXIaKfr4eqUk70tEPQ5bmSZXwdNwUGiSBJIAbUJZzondHLQ5lkfj0Aa1CRRcJBCeREa+RIkoL9c/Y0gTTha/tQy9O0YmR+6gDSiXLNlX60ESjJOP2glr1ZmuePIVrEWCqI2I0FoUDSuW1VoQXhS28UGl0M0Zr0NwB/qmgI4+vykPdb+zTv9vrX+OzihCk8xdhGg1ChUyiymctCoWkjrrTVKrUChjJn3stAFrX6KM65WHkYPKe2Mq8EuJlLd1/CwVlXlBVI2foKKY75exflAVlWK6zPqNhHq1PWe/KOmXlIi1pna8hchPol7Uo+XIpTmqy0ErYs4ZxkYltRzCE6McD3qDMJPIfJPpJta+RBGaQaISUPl7X5MvMvWCYLFJOhhaimwXgmSim+2SuVj9o2gR4GmKOyZsL2KmQVxjYkQ8V27ai5qD1lrAARdxwoTvqAAZ04ZHqgCxK4b7bxo2tw68fBNAng72y2Fk2r5Z/WaPGE5afOrtqF6Lk9uILOUjjViRVPk4aaMI18cjQvLp+o5rSmmXQo1Il2RpvfRIiloqT4AEDpfk1b+SsVVdBu4rYycoF0nT2iGVC3c32q56shv3420rO5Kt+oyi4BoMZ8rspqvuciIqG654zMZhKZSS866uy5G0WaMhS4f3n2WvuAaM06fHfoZT5zjVooUQ3eyU5KAFUdSGsU5OzYeTYmt5JScigTjD4FM7CG6O7MDmaOeGS6S/znzOrOS6+aJ7gbaTs0APX74kA1j2iKsl7BlzuSghB9uDWXMPxj63Qd+RRj5rn8kJl2fsPZqF+Ah2/GWzzHrVv2wHcx343CwI08a58Dnqlc9rr0MF2xPnT3Wz5GOZPyDKaSC31qkeCSfApjoEzUBMgWM3Vo+mj6NpNLVWXU2HAzExUDohTSuSQLtzNSdpW7IAxM/O7T7Vv4fr8JXn2uLsWjtHXNj1iaUL6Ham7H1p8TaiqTGCh7GWQE2BnVpYDDzJjvgSWYSsUnH6K9iRDFttOIEmITy37LOaBJsXWZvQgoIDm3HhmJlt0DdZqaWIkGUNdP3ALUDahq0WWfKO9quskhTfbjeFmeT8eGa6ZegreiAMxDthPLGJJoDPMqPhoIwx7/GeZYCaAKKItD9zY+v9TArmZwp52nlfIvoqq45LZLtKBNwyhKC5oKgaaAy4GdTNy2lE4yJX4rLW7LXR2AUXmWu9UmoMglCmInlS4PTbcbqgVbfL/Kjx95ZVAASL95ts/F4oHewZTLLRo5QeWVrG6h6VjvPHfaMTNjzp3PKzzKgFnEQTFWc4ZyZePahFquDAKxltVqTOKDJW6+lUYdv3Ur5HQMIC/kYv4k+uBXOWAkODBZuXbUSjQPfymSwHjYx0Xcb6EzUCfoet5ZX8moRxBpr4Rwz6X0zwZAxNCMKIZIEuY/cBAMMoKffCPdD90OuXPpAPhp8BpbTP7BOGhTrX3OS+LPXrczUh046cK7f1zo1h4tMC8PEGIBoMgloQqcEbXuu2o+xVbMphsTCtq3AJb91gfDFQMCz6qAcKx/WopVZn1kmo0nra9bZkB1bvXHgLHxTYHCpOTEkIMgg0EU87vWSJDVDuA8MdbySTb8cFbrlxIbxPGgmfe4obkLBHFjapfeaP4Ocx2cuww0rdWr+5BwAnX8TONFA/BEDGJndQ/3juy1isVP1wur7AYkJ8u+hLhNkZhJdQ1fKzWJBs+eggPhvUpT44ey2q932uf/8Khk7o50t5/K78apRPZrtvygsz4CiOAnGztJfqfdc8EgSh5YbRsHX5r2EI4c+5RlY0mNbLndXVhMufuHyMlnrBz8GlG0SkntFPlbEw6nsOF3Lw7gF//902Xdqg/f49Bl70tRm1qfIanOgHQbi88igOPhngnMC9LIobe2M3zqCTg+IXXntiLChUHBzxfbCIiZC7ZfkjOMwjSah+sXP42vBR3FgrWk/o0ESHgnWKhWeELjR2iWKityRj7ZyKgQ7yRjAVr6SNJNCGinAarcnv44J2yuFTawTRODWz9kzMCKLi6ZXMlpbegkhoKFsrBLceCcQZ6lfNWItTaAkYw7ImcweF4wRbjafCoNGZB+cqgFISZoTxtodHtmoI7G/+LpVb3QBcNABRCNy6BZEK2cCpfp0xalPObVwDxmzQstYwSxynWhQE157NnBwUOHYNnsGaKRUAM8zUT72S6ZZAnIH+2DSypvitatxWm02pO8gPzoU1ucoXJo1x8lE7eA2mPzbqHC6u5hW/4wrGM9apFnnDcWUjLQd5Rcc8jDVQ5Qljma3llQybBOIMN7nYXfPNyABDYAyA3GEPrD5Q7jDAG/RmgtDHUX8XjwToXasXxMFCb7wOZf/KD900C527vm9buh/mn5LSD7rZ6GjhKtXao1xLXXYRabo+eonkzLRvmlnSZtcbMkmhxHdCZe2zb+isjfxj7KXo3CrZX8EDvpda/m2wwWQqrYxUFApyjla0Ds1XplLzzOmEJC3i7AzvisPNZ8QvaEI2YWohIyzmtkZCR5BhbIFzoEV7ygD8mYm4fnw8UKDE7TvbCljCFRN2ghyM+HZV8PAWZeC4QSJyhBm0iKUcgZ3nERlDBsyALVswy1irDRhwGiwFfl9lxuzhpIEcYJJb7A2kGxsTPrFoouyBOkz91CuhmoRxXq66pj/aXNx5QFKOeuAZrLxEiSJBmtII6ZCyA3LxTltYzYBMjJPPsKPWlau/w7wl8kTJ3Q0a32gcUsHAWo36o6pzR/NuyK0Ni4tf/pFkcWJwkRTQExYfaIXIRJxqoF/1o9CY4sqdW8BI+X/AdutbND7xEVDNwCbJoLMtoEoG9OQyeKqrH4rUZbBeor/I0Dm1/l46zkn05IDhPJiQ0qccgVajL62uHBDRoABJoBmmu62TsAGdhshQ91XobypkgGgGIBID9y2IlBgwZKb37MvWTVs3yfxZKG0aVC2X51tNGbhxqGnDYz1KoG9Hn3YprXDRditNbxxXtZNE12HIoHNGEi7w4o8vRwkV3MRDgoJzKtpO6Efvf/TRjj5VKEfUa8CGVvDWTxtRFHoMmsThNKJI01Vvx9THGlF4oR0TY9WkPCjNenklIeHUGh4PTvGvod0PfONa+w0UhCKZN3BQwP8lhLs8gvKDG9j6qVciJ4kOy/sdJDf/89Goyf1ELvroncNua2qd//ZHYzdjzZSSMcUwUklKd2m1yf3ln3SwLlIW3LSgffQUWzT0K47dV9aT9sMxDS1pRGDY/2vBBR/4IQBBCIEHYYhAFGIyXCiyEdtKpDK5QqlS22m09joHvaOTwdjN5Ozi6ubu4enl7ePr5x8QGBQcEhoWHhEZJVp3MWL1ECdegp566a2PvvrpL1GSZAMMNMhgQww1zHAjjDRKilRp0o02xljjjDdBhkxZJppksimmmma6GWaaZbY55ppnvgUWWiRbjlx58i1WoNASSy2z3AorFSm2ymprrLXOehtstMlmW2y1zXY77LTLbnvstc9+B5QoVaZchUpVqh10yGFH1DjqmONOOOmU084465zzLrjoksuuuOqa62646Zbb7rjrnvseeKjWI4898dQzz73w0iuvvfHWO+998NEnn31Rp16DRl99890PP/3y2x9/NWnWolWbf9p1+K9TFzOChRUJ5v2PQEKGHOQiH/KjAAqiEPJQGEVQFMVQHCVSMqVSXkqn/FSQClNRKk4lqTSVpRYpk8pTRapMVak61aTaVJfqU0NqTE2pOWVTy9QqtU5tUtvULrVPHVLH1Cl1Tl1S19QtdU89Us/UK/VOfULf0C/0DwPCwDAoDA5DwtAwLAwPI8LIMCqMDmPC2DAujA8TwsQwKUwOU8LUMC1MDzPCzDArzA5zwtwwL8wPC8LCsCgsDkvC0rAsLA8rwsqwKqwOa8LasC6sDxvCxrApbA5bwtawLWwPO8LOsCvsDrmwPWEXhF0YdlHYxWGXhF0adlnY5WFAioBIn8rBtWnuPuXsig1NMvx1mGY1H7LJIPQ3UqqLwctAMMOwG/1mfeDR88m78TnOWRRc6N7/K7C69QcVfKhHD0B6kflq2OavXADB/78kgfZefF/qdDMKp+S63Q5DABILkMMt4pwY+6zsPa1BR1n6NIsTTa6uY50++JRBn46yzqZYym9vwbN0/2DAqYDizDNwpMidEEG9CfdiurPAz+se8nfPwSa72msCSMi7tKH2vUu7ZHucf+KEHHDtGvorVPtViiitdbXLfwm1lb+Pu7W3G2zTGBwedwX3U5ZEp9JpdXqdUeerC9HFNgct22Fdu9FR9VLyfxkB8IGFFyHsZS9NXgHgNBz4MFudQmf3gfnoghOX3+5/dAJQUgLy93Ix3wlLAEi4cF9cDQD+/Ki16nd/blYtqlN5/ccmZar84vd/1QYCeoFpfgF0V2dNvJup62wM/7p0wPWO2ao9gjxetMtuW5hd7YBi26y2JuC8/7kxNsIjTJQ4afkKFCrTQka5ClWaZLXUSmttdNRJZ110c7/t9kfj0aa3ob9DSmoGRiZmLh5ePn5BIllUTEJSTl5BUcXjbLsvxEE3aHPCUSejGaU1WtnqdTgPJdAmHaK4xLJmqFWYm5vbJQu8sdIKRTZiYLgE8REgRIQ8CUkppYoUKxGjUp1qNRrUOqteB221015XzZbb0UNPfW3rY98RPQ0tHScrGzuVAE5IWATrr/myUtIySiRlYxYmSPbSIRWqVKuEAQmGSAvgDahBkecljID834uw7hqUAZ/5Q3I6lR305BKDCsunHmUwIv/AbFRUAYmr3a7YdvJ/GafmW2ixk/60eZD50ngFXyaOhd+dd038zzu/4TOZKqUuWNLeYW/3ji4yWd0tiKFpFi61FjsVp6sZOpQJTsG20xVdrC6VlQwtksgSET1owqwo22gOrngqu0KvUrb58ztJHey9jn6tuQOKuq3RbCuqDZKUjj1Tv6VQskZLGfDS0sFQQ0Kji2kFq6RW9KZQ9YimC3wDFOgGrlVJVWmk+jIrUiUWYxozdSI+/2FAgrz724hDWtPWBUStpzihATRo7iAGEn0IDIEnJs26Yacfq0B3G2d6+xZ1zUMcar5FrUkj14bJPag6BFKXD5/yyCigk7NX9fRpDDQ2bIIoDF5ouwlvV6i7HOvbRYaegREww4l4lT+qcFBa+CUDPGGMDx4oBUuED7yccg6tVdMDKNPn4QyK+EdakpWyhEn/QqkSr+rDK0ESdcGSfgf85EftS/7e/+VuyTDAS5f5HVJFw+3ijlIv7uMRaMsHICoGQS3dfcNYVS/5gbXwtQghBwhWq2XE/BRq3LFb4jfnFlSkj5Kf0LjDZO3nSqU88YaUJyH4oKRPDhYquZY1Ti1YOEeeYVLBF/pMJDQEXshsw3OlPiHZ2BmQ8LyRgZY4mBKiyOf18x3RClbD9PvMxvqtBiGTnBhwGN0oO/l2iWCNaGP/ci9nez6sihUdwd5bUkcTA+sBCYHEAymO3JsvKGM4g9x0R8n/zye9ySbbrlH5Ei8MCuNiuQc/X++3Ead6+5xiAjaYk1TUYwcjPf8W7/DVw+sZQDJVYwk4ieu1ypjv3HTEAYVQjHJckSBvjFsxUSeyMAjL/nnwURJfPDDKwgFJCXQsGYV0yMdBSdg4IoQd6QLxGCW+KzJzVy15kyus5+snrCeU7s2ZUbyxuqic1+NrcyilRSSfOR9kmm6JIUPfJU/wJ21J5wrcXW1kzoxTI+zRDprYlod0s148v7V4I0aPhJfSnYzt3gLAuOewG0cuT/MxocaXAK2fW9Svq6yPAkHMz3TCSaWho5vD9GGwjBIwygD5a+jcnScuV9ZbXVnNszon6zClm7r1h3bWyoqsLagGHxE1uYKoCzM3zZStc91i2oV1sw2p4bPRmWfWdRE09sCnFAe0G5ApiBpOAOfDJZEh9I0GJiz7B3xW2Gc6kOuzSA6yggVInnvdr7C0/zLbCA3KkdWySrDgdkArM+NTsGWckbfVxCGoBDGa72MhKYM0PspxxcAjsoV3glzI3Gq7p8GVc8BC/6k8NcUX5Wq+i5tgGSVh+RSIYnRIY4aJF7SancUPjrT58y3JHWF2A7iQt+EuoTB1tvQeH7pRAXxhsEwhn0hgLDEMsyjDTj58lmmK14H5pLb7QeWyhzi01kTmDDDSTOCBEMnDUYt3xFZPCQXEidBMSUDlZHAgHzepdvjoJJaHrIkGoFlKsLUNpQ2lXeXm3BLtKey6ZFF+ysvMR5TrcKcvrx6XRHoNVSJirUmKLsSQw6Azkurl64rs5FP++5pcUgicaNdJBCaAsNvdmD8TTmij8qpvQ4KdKYsMO1R0pCheZIfbpDFb2BF5jN1AixIYDYKSHLyp3QEf3iM9iSoB33SX+yaywnMW8zrZmmdFuguOjxgZKgM8Ro/ABZ5gnwZCtXFryi77dtCmf4flYDJcJFJutwnDJ0AXr6i8Fd+MAoNUcvlleHapLoYbGu+wBwy63O6qSq03LCwqlNdkWMKgmGLSmh14C9i9fs/gdd57jqV8OuCAfP0RLeao7dMsCM5WVryDTTQYbWMW4CZL6ULFI0OiqBKDtvdST99KHiHc+9yWe7e4ySScUjQqx1bSDRa6PzqIdaIudquYNaZT7DKl2q9FU9G+J4JVEr2zJIyQZ4oZfq2Rh6LkY5t1FIhzjBGNBu1cdUWlSgq0xgFhCO92winsBsnaP+pc7fdRsw+axgR0kcEjhR5Br4a1tZHd32EZmeaXQaqksX5tu1KUonx1GQQmxp13/VCEcMeaLApvXxedNI4LjRT9qavgZisa36pk20KXQaEu6DNzDUfo0FoYcl9a4/qR2IlzHFKe7pH9BBWDunYyIIhuXAeFxnkWWresn2Lfo+jFnVs0D9Mz27/gOohBA6Yl907zq0vz0A8OvfY94/KuYMAurJErNZNgk7BdDr2cBItTI/X0JkM/TnE9VpQbXPTPpGasu0eG14K8mveUDLKQbhhw96tmnVhb7b11ItnHg2revmni4ezTN54JVwGrpdl3N4WaTyh0t1+M2NCr75QvdmExdyeMm+pKq7yp1SKraJB02+9zPc0NKI4Qqq50O47esA7aqIfH3HAWRisRpjnX3rEMAmpLFkUaayBXUwS8rOvohOKmsEg5m0Dc+DWu+6hEBRrcZPblqBa3+XcR3HNdTDSvHd+wzQUO+vBR42yjeBlENwpuVSwixfVrivF8TjDUEYbHrZHcbh8fM+dDFZVeNSBVCdxuZsVS5qlBSrcMKoiCSto6drnID5B543EsJpEz4Zj6g2GS7tCoUpKP73I9v7ipife2DVwnRYvIITrqjdSppk/7eUk2HbtomGCgoZu25ce6wFuYcEB9zJ9XSc+oiTlQUxskIpl0K1tTXB8cFaRfqVZhx2530/lX0L9zr1Md3tiVNq5Ipe1IaYDHXaSMCnVh6ZZMw3K2I2ezT1pLmvid1hA/pJc8ccxGFRq6UGTSc2EJVijK4qK2rIx4gXjSFj/kY9mivQrIKAKBUzKYdoqqcpTVo5ZtqligV1V3GL3IriC5v06pX9P+2bR/F0Uhx0jCTTo7GHMz9FPOaEtdpQeb9AXqSTvbTUUybU21RvX7XK+iUqfT3KZ4mr41YFrk7YNDfHHi6mNu4aHc19nj5vGZXksf7qieszBwpEmG7SXkuxtNxeM85bbXWX63ODHorf4H+kuGQW/Nzw2Dir5/G/YR/z/iiGqf9X/UaqJWLX9AGFtJ+Hr6KBkAiSVRpNxxHs38fLyE3NssvJwR5VRHSpnz9WbLzcGAticA1tu6LETXOZ7tNiZ3zNnjxh3V5ohNW6uFurbr6y6rxqkT/VyC327qPQjoOHTEYKBVcBZNj9SZ+dh45DXBUE2dXUzmtRnaYEVgToSOdBfG9BVkaMqzbjqXKzrLZYjWmZl5SSalvLDgmTDPU/3DRJ343pByTgsZfWveiMk+07iMSSjFCZuny02NWvLbBMX07+mmPwvmau9joWI/QQks9i43Ia4Piob7+be00NrJtu+V9pnycmtenzODgesxU/Y8Yt/YYSu2D4z0MR+xgcpkRys/vhs3FzhHvLAtNi5uFxc6yA8v9FjyzNDD64XjD230MN+ifKeyj5IVDLbKDcNQcKgj9qUJLp7FvCbINxTKFaXzDffihtM3RggPxgt9Q7BZwxL5367Qb7UMMxa5POHgCef0mD9jqBY74bSWUQdNW8JN26xnnOvP7ItnQYWmikrkw1uRHe61z9Ldh3yTLrafrTq9ulXbvjFuyN+10+pBe3YoAdS2xH5+RXVS4Zs3ru3izA3yhlV4dap5aRmUaYTyHPK8IK33IuWoaA6qSuKV2tJdHgWoL4RR8y4v0HneeZyLSebcjme07U4zzcCihEXbTye2iLNPZ6wXdijtpS+nkgcfztorhU++etu/37jjcywZ0WLBqHaysKI0XAoTtmJW0a7ZGCkFHZIXODvNLV2yNIt6BqdKjTL7IrepD+LEJ02AOzuXMoDMlCskPbrBTR4peKR1LW7z4KrtG85G0BQuej6r6bNjdVlo9iZFmAlOSL01bYlRWlUCnxvzRHImfIbO8zlKvyfpbrsZ2lGjGShFrKqR5MRUClmqjlKYJfT0jwDaYI5B1ix5j8oo1XZuOKZSI7YAj2Y4ommmaPvGTLTla/hEoWPVYxKuU8DScqw+0xanNb3pUUkOXsbPRyGKmjNC5WUu8iVUbHnzQZIxUoe6nKoWLBPVq4dHmi9Q347RE9tKfbsx/7doz1Z4nv02z2t2oJe356fB54vfqxefCR30jAtImYzbc84S3aY2YbtrZHk+pjfO8rm7LVAaik7xNtEz0iJIE7mdYDNOgUKjYqJkybJFsn3OOt1yLYdLpI7ZwZXSnMxLWK9f0A3FqYxZO5spTa2OGkltt1fTPUAMs2R/amCoT69/+tXFWj7/dK31s9vH3VYYjU52k0CFhfpZsRavUP6iaYazFUYiu9VTWB5M9A3SlHEXSRAZdSPxKfRPB9yMgCxb3M4+Lv9+Yj0FR7t/q0oN94t8MYU0PPpFiVJuHCphELv+YrT3v0o0kFqZlrGrEfcom0wGtdGWxlbADnxyTD6sq5zHv2WuVmH0yQP2VU9F5S5zSbK+HcWRgJRd3NIelDrW3meGpyavidhdpZhtYdYdtFzfiNWnZn5rieENVX1QWuuySaPRSBmSGOJ0OrsgB3Tq+GpDvhEucdb74Zui5X5INZ2MKLtqYbKapM4IgUyDZkRnvhWRtaaVHWbBrCMXmld7vWWyf1d/qTRbbxwW6rKB7MyDGacfFIsvfBM80NEn1APDY/0ZGfINawjQVj5YShx7vJXYCo4Ro64u511RjvugRQNK+/8/tilUJMtyuHn4eyt9OSK/HpYXByXm+fhso92kg+xO4+zcaTqTQalEDbo2IKaYyqWKMtRpUpSWS02moExeipIwYtLrTSjsgk0jWdkwicjL9J+9gVtXArHU3aPH3pUxy7Tu1a35aUxUooo7X9y7pP+MrUqpqTCzzJpKqmOr9IZMToeJhcbnfwhQjq4Jrk9zk3+mDPfvIlwP+Xn8kS4CBL86QBT8BBE6SzPAjMwb1xJv9tHhLO0nNYMaspsPH8RBhFinWkcs+M8bjJ5H2qZWkWbMjiDyFdx87CBBiauaPhWU9JPa+m5NZW/Z2ZnVPXkRArT2k4ucBHD3T3O9PEiTIEMrbYPT+gOU7K8mU6bE16qn1gen1WOUqtiWmGYpBQzvn/5t04Ro+wicvamwf/o3TeNHLsWcTUBIMZVJZZT7ZaVl9JWA7kITgnkorodNsBOOKb3OeCKQBXjpj1J9ct71UvN4XqRIfpvD9uta9Gwf3W8J6+sNrBicQhx+uoHYMHSYoOAxzIdfU7yCP+Ut8j8FD96gpP9lbEihCppQVbk7fJZV2e2r9JjdAGM2/SpA9pOdG03lUmURVDy1PrSxN3qjDkXUGpNRuxF8dLT20Lro83HmSoWy3DBNyiBZZkuFAlsxIWZtyD7l/PddesxhQGDMrgfLDiOGzTAo6X8YXf4/0UuNTncETd5grF2qnKpauEhjxnR6s1WzCIgp9iqxumg0qXYazUbMoM4Woacrac5UvM6hVxQEJWh5ay0IkCoE0usQtSxHjF4P0e2p3gYnpC4KS8Hw5X3EING3GAgpVXVNFUlkEqSzGiC9FUoikyprJ4M3px6Uznp7ySagUo0JXJr5tvj0A9CQ/6BAlT4OzkqkXs3lmNNLDemcXMfo0VmacZp0wv+g2cBJdSkTEqx6rokD+LeaP6uuabo/h0s6uXNa7oc+q7jVVj372Ryuy8WZ0/4cDCe/6hu1Unji9vjxD08sF5Z+1WcD/KQ9x0JsJ+05+QT4i1IYCrg9oUL/HrX8M40U5ZvIOKw1vzDYUOGbGYi89wYqsaowJM8oy/1vjlQoegx6KLDShUAwYceczuzfWBmZVL/R7oZ42l2MaEacwoHcfueqbyMcD42RR/UbvW6UM/FDRjSjFkl1M9o5ETs9iQZRM49FLXZx3Zl0iAtcFEue3ZiSFCH7ya6o2SkpMOEw54cagt1loYYmjxY1I50IataqESvcCSNWIKaYKqXKMrTTpCytlJqCrZNGFJJsRKPRW03wethq1msQLYscUdg6CdwcTRBlfArf+4Q5EW4o6w6GGvIteQ44JSVqdhfZT0aSUox5do5HY6SIxB4NjV/IQECxVKs1k8xmRWWZyki99UddovZzL0LucOFtaltlzbk1Fjwi8TSdUyxHMG1NldbqRdxeNJuJPBLCo4KKNxBS0HK5oszYiShKgaEeuxSpKFBevpJaDIqfw2ScZQrOM3FQxAobUCtKjQHvt3YRXUE0z2nvJrrpo6h/+p74fivoOkocFEziY1GhpEToO6vZX9FYNqWsosFv9lqhxLF3i3RO0p/HZjegLYJgPYJEqoL+16g3ksxGPZg1v2JSoIWs0cOISoNYkTLgJy7N3UNE3zlJAN/R/A7YYjL87ymBxFa0NU8CwX5yfe32h9UnYk7RI9t/rvsFtElsHJ5V/PokkWxkFjAOEsDE9ZqS7otiBItSM/yRgCfiCBQaD7Ijfyfz04z0x8xd9p2sxxkZvcxdoIRLkqC+YTBnhLGmoCKG1b4glir0NWhCxjzUq0dRZDUSU3qdCRA4Lcg5Vld8vO5AsiJbpbN9vcMLmSyGTtbNEFlmuNOwaREcpZg9BY4/nR6/mZ+1FkQvQll8Mzdzdn4b5kL0NK/Wv9Vl1+h1PxwTDTZmUd10iPunjzNKervkxPDlHmYM+U4WH5WWJoTdkl9ZH+w2ZhfjUs1TkqXM9N+0CADEhyL0mbOg5wn5ZN32YZHsPppmRZ7Dkl++KVhRT+Sfceu/pPpgBB/sZG4gMi4DKXKT7sKq+tJMciIKW3TaLv5alRargZnvucgSNFug1LFZz+/1TMBH59oxZylexvUGHdvIoqEsrvwJl/nBbkdCYDTusrvLCypBSSosLymTIUhQoCAgmcCTK9QUvqIYlKVBBWoiNJAV0+ksqCE7V6CBrUrdsFqNorpUUGPLdVnNm4nNm8nNXxNfm41QJwEElGBzU0UZWQYbLWoNYoHnVipam8Db45ySGc1dGRIkY+W05uJrczCrkIOr5nMqx4yZy4HmF0Dgm/vniGa+u5gT0s3Sr6fT21yGWUB2Me1YfG19T+1lNe9ybUNP5FjChYm1U4/WXrNrXs2cdhQcPorfvYqHP8gvP2s0nsXb8isSHwCSlM/IJlaR2hlWAkz5TD1y2XgBLU2ZKbNeliq/E1xaFZ1j5vHapZP4k9I+H5c6MYN3lJ6Q8/VmMRCeVrwQ4+IXisOwmiqn4iKCiwRCytVLQRNnpcLkhuzum26wD91Ogf5NelTGNyA9vDozosBw4jPDp2vCu2bOWrSDACUl374qlpdlG0xWHWK3GckoVFMelptN5TOVBWB0htNz9KSHAAyKqXLy8yANFosBNtt0inhYzLCL7D3IJ+aRF08nhKc2lyuMqtKQAmzqci5n7Kvkn+O/O0LuAlmUouZiiod0DqmNcHvcBsNh4224QEavmUNkjfhxflLsVBoDoLIxZKtobgLZFKxGp41galpk4Bg3fMMlE6LULKhQLZ6EYZazSod5EY9vJhJDjvOCk9ELU+rJs58H/u5gy+EUKQv1KFbqZpeLesXmLMkzleq5hC8yzyvP8bJtZaaiaTVhrwGDlcIc666gyMu1FRk10rxiodGIBB0aoy1A8K3Tz8u2CFSYEZzCj/WBoiqrTVtTrbPSd0SNbc5RpcR8ed20FpknmFHgLceCkRoEfLS2sHt6cFkqdxOLtYmLjUC9HsTicaOsLJvzg7J+BKQvsXhdiJW1kcNazGJNZ9HMJYHjyDvvlMYMk8cGI14XIMMPjKEe0CNtFhY/lSqjnhxQssWg0sj9lNGvLiiRx3evS22Qpa+VTXulSum5i1khf3KdbGBtrloq7G5UyA6sxQ7i7QesC06PaS2Cbl3MUDvw4d3xb51VK4Ymeug0z8Tu7lFpWhzeIruvriWS1GatWGzVTv93kUULKdy3HN51Lvc6j3MV7NruVc3tUAHhRs6XTOaXHG4f7NzH2elJgp74Qp42c2PmmuuqdBLhp7rwgy27qIybeEYmP3SZvX+Db9XyPOC+lKycl1V5DHu8U9movKnVfKZ8sQo6jmdLFkTBIrIjqqlStTpSI9FEqO28NfD0AfLDCRnixPR6+cmAtvvbsSqFJmjSikmfsiUC3SphwfweW5VMXYZoRYU++dwIWWgFqtc5TXN0lKDMF/6sMJsVSrOJFmEyKRUmM+gttUmVnosK5Ctu5s/xWCGdSoiF9W16Wd7joSnjg4Hg+CmHCPNfS/qwgE7QSxX/86b6JcI+rPL8RKC1ww05ebF5OQ0XQD77cz9awfq8Em2cFOzKuvbuQUsS18V6ZgNnQ6p8X1DWgf3vX9Eety1nbr2+rrfSvm1BQ3Gqf6jUJ2/39npk7WXEEGhpK0ISSwlZu6fXK28v9Q35S1LnN9i3Vfau23od3G3Q+7hCJ4uyk12GNuKNaBnb6UKH4tTn4DnitLRN/kjE6kZijEuekdzIThFbQ8DXACe3uDEmK1ssB9WRDnYn0hhgCZ3zg2sN+37BN4/ajIN1DUfnL/vA0kwcAcX7QCd2y8QDONCHXAMuoJMbTQVMILnJCj5rNRaxV7n5Em/yLr+905R1/fXDFuKsg1gj8+7KIDPQm2zFoaSNnIvGX31d2wLW8Q4sErgrqN+fcIusIONvjTvqICqpv66zojN+HcjOxLfjG0QHidPIGTwIwDsldc+nmmqfcp9xI2fesDZmliEAp++YfI8FDPnaduI7Z5PmxPmqWUvwJYoZFjCZ6Qscw48lTg6+oEun4G42W87a3+uAxczPhz7VftpH/qbfszPioHT3kB/wH7SLKKWY3yaGvhJjrMwr+OgY5p/pafWCpcsEYguLi2RDfojhZ6TX65bOBvpW/sBb8VZiLdS7j9wHLA37OnDeKJ72oK+nrN2OnzoHtKVaQ+qgUCn2d6DLP3iH0TN9B2EUP6EALVSu549q7siIUybJ/ffC+c1MZTE7eaf3rJo7uPfg3YhzcTmqYp/isD9mB4tziiXsyQqdQqf6P37xpNQMRP/2tOC7q7aPxtGmAySZU/EeNMfgFs0bGKSFS2diu3Nn/4JlRrMJ27JW8q7+Wdh/lv76oxNYeo2tnarn48ff4idw2cp3xLWy1WiTOuouspGX3MxfKNi0LCoh8ghyVHugHZv+lKJ1FQV8GuysI0QBiruykovHaxnYB2Ledg6hk7vBPxtd9AHsQ09cXMWPjpdKyvF/Gn3rA/objesbYZQx+O9RLtx14ja2wOEfTXSBYDMfa5mlOeawNo9L+e/b+NG5VgWPIDOF+ztxJkvYvZeaEp+rTp237gUuSW2rDd4VS4q+Sut2ODom0qhz+mtrblp/NIpK6vBK6ptl0gXrFA5HnVJXaTaISvPVa8LkQRlqc5jQXKcV89qM0L8OXEgz2o7qtLPvUuGMdCk1ZRI6e/CMjt53bqVxMjrlwo50+ruxQGmd2ph56kS3+nSllSABThS7WVcNIk0AzY5NAOOfRyYFKfAEbaVWAfBewE/gx/+Ilxpys6/VM9KQWmhXnn101sCfLl13w9Ml13SFneei9ZSxKLPVtGdI7maPWzqrJP+tq/gWohev7MEZ+P/fJt7EDavjZgT1dOf34EXlAPeVv5NNAA/viNZeaA2LQvbBKeH990hlJz++uSN+Qvs5vRds7MGbcBmoH2LgKJoY8/izJ2AYCLvmx5Kx810gPeTSuMD4pTAEszpumxy+N00FBaWNNHpjg8/3DZH/K4XOmvCb3/+msLChlGYcys+/RhDPfqPT4575fMDI2ZHO5abv4HCOCOEghEdA0tJ5pbG1NVF+Urq/4F//+d7toPDK6vzYD6F5RGyoGuSR4vjPfp/9jVsDoqauMG7endhiybd0d31U7xh9LEYoNmIngNGsGubnoXlhifLNq/2CS0WagnrSb4HUkNVm5H+EfhQGB99osRnUiukn63Mk3xJwhVtS+BOF8KX/B3G1ciKYbTLRq0juSwjKUL1a97uSDl+9YGuSCJl2dnsLflWC1+BAP9o14PpunTu7jLbbb9sNz7p+Dj93KbC3weaFrGUf53Lm8mUrV7LOpFfkq+cIQlzXStetW8pgdvK09wLg24gfwPe/jRcKfMhUEB/hOnIZG3UywLCPv8fZ4vcfYwAZwvQ2TMfRYvf+SBk/Kx3zrwYxm/4Zpy59JYLT1+a24ddugzf/yHzfofl5k6NaP8nS3pnXEgWGHe0nw5AGgY1aBAo/WiuP1AXFyASzNzpqZvi9+N0g8f+hKuTaoo2/sxnRx+5TNmxBTagZxYswDXgTiEb/f60wABNlAnAZ5PJR8ds+O7E1wvyV8Uvk5FZirzU+Q5AaB1wo/tApZfwoSCGbjhBk/GMVWI762zHL3ICPRDqmW33uBp2uwX3Aps5gcbdJUEuue7rbkotKtvHuTKBYY7Q/89h5KjLUWuML17aUYq7orKsVisniuiz+bPF08WzwhEKUFHralSq7KPIi3caWZNtwrkrny8pxKUnqjP/R0+f50iY6sva+wt4va/psSlcILnCUl3mZrwpXX3n8zaGd/woMHR3015S6cU9NiR9fQa7AV4CMjaoAV2NpD875UkDTnuWxRROLkyyj8wM6rSMvHJueel/prCkoo3nrvRQkWD+PR5Mv5TJED4qSsMQ8v0Fn90Kx598ekec2kJWJxN2ry1msXq4j8e6VJUzu7lQgbHC36I119k67sa5F7/Y0f6DmZlKoSCT1azu1Ul+RGIKEDNRS/EYe4tNYYMVcRTQ1GvNYgKaDtHSQPlfsNJCOKvYVo3z+jV5q3GAwbXi/qOw9S4vKWlTPJZLnKtWys6q0r9PCYVOBlmZVWBYts6kW1uCZkzxLqNRaD2NSbo36m+QJioT823xqlZxRzb+Vn87mJ38DhBfMhBdFpd9syRsI7Msiy0oWCJOz+COF/JGgxFhwMxqMoYb5avbQBR85u0gcB0FSSECWRH9QubqigT/Ykze+6I9A7HoU9S7/+SozzwOON3/Cd7fYKqfPe9CD+7J0NOHOmU94u7GOpSSPeA9LFBzyFFWY/ZHwce5Y/NHGcRxzxHGYosmhPPSMHvwrHAR8ZnL2TnxnGzANsHLJYX8NMLrkRRm/3+Vhhga81ZxVWq3KAOsQn4S+YWFEFrbkke3HZX+Gf9YWNwybgWaln+mnMgL3SjSHifqa06NLw2vWVpWcHpsNotUu0YazLpN1TeWzfIH0TnxnF0aHm7Fx4V+1C+pABuuvhffzIcozIXfxp/wuACAE08ycPH/G+/An13izRxnedo/kdmb93dxBiftR5ps7rqU9jIlLWS3yeRNQMILPpdFS3OjsX37Af/glsJ8TSZ6oCiZsxDPxqjnvIM54y4kkpYavsbX9UvMNvUGZrlkZZ3dxlEjOrSMltpYbg6OAdDbAogawQwqQZMeC4/I5l14SOMWsXRBgALyEwdN0yRiA7yWWC4nrBXjty/oILoDC5KML8M7AOrygvJmf38yMLAjhHNj7NTl4eJEM+poDxv18loaebfjtqu1avME49XfjdwMQ3jTzJ2Zp0g2DjcBykwVZfl17Id2KiLSrOypak6wjX/wn5kl5bPmTmBd7AhUD4YrzZMfIgs9mkDPIq40s6JItpXuz/r/3doCtumEvkI1JU/T50I/4j32zdR4howwl9SkcT6qVPwnPGxs7g8Mk49s1C58pn6k4OQjUAyyIo4wBXGXlEN9SYGZmNQ+Tg3bjXnB56Cl5ZSitcNlUUA6uwK5QgIPLMbndfUORp5ynJKpd6trS8gp+WuHWKuQrHCcHwRCeia/Ez+Fkk0tS3hJWGehzG2vnX9qxci9D4e68zeolcz4q6k8HOugj6sNEM2kuqm46Pbakau2acClo841N5SLbsiuJabLSX3f6Pb1tzdpJ+tPjql1WWLNqMtFYQ7SXOUXo37XLJzg9tqF9JjkTjPybd2HyRCztNWU/bOYmjD+5dKwkpSL2P47UvFqn7v5u613vT4zum76lxMC4vDpU9ZzmQ/NZ3gkmUsGVm4qlvGvXIH+3yH5ZRH5UuzIUwWsuD8nPD+O+eFUU0yCs+Vq5zb0hud1rCpNga1WtZ0jWDU82MGBX3G2Kjbtraiu+v7LvRV2+BkTJKSHec+91qq78QwDKjZPHMpKuM+DjmFxTck9MHhjXZA8tI7vtJkByUbwv/ZywOxXb/bCcwHmqMYDcrsiCyDPOMzXAtgPW9ZnXDeUC/tW3YwN/PtTPV3p6tHVS6Yw430H73gmbUGTzBJDHZP2oY66Pb4zs9GRecF7wIsVSPUR4I5xrxBtwkReT/M/pFTjf2w2tDXIRV/r8klZiMAQH3PpRlf649bHz0kwpK3uTli9K5w/i6+LsG1vEUPJt9LLfaHBu2e26+NGWs4bZ/2vk+4aUy2RFgkFksGXgaXfLGMpS2hf6bBL8ErKDDrSiKbuvsRnLTo0oe0/ksk93IH1zSqY0uCU0l6+qFNDsM9jGohfKnn91jNvyykpBE9/Yn4d1/vH0D6wHjbtNJv00eNFXgHaEaOvx25pPTXcuwphfshYtCZ2UTh/HgAZB2cYo64DIpXil66Q0xhBajDjxFqMHG8zutJzaH5+EbFVPcaEooHE4JuWGH4Pv9fy9dIlJgej/jht6Cx3CAlmBWROcQBdpk6Ro1w1O6U82bOSe3PIoxaIcpdEQHPCSDbiM4RUSb1vnD+KnF8kkW8pKwVYlMG+wwUjTXnqez2H8MUrvZQEp/3VzPTiv/2Ow9Xp1QCyvkfkeM7rVEfRujUp3Gdha9ubGh2fLntLX4q1tt2f67vGPPNY4bWDNIZns4YGFn1lNm17csPHavlzjoNHqNRq9dtzEzYQ7A66XOSRRVnJmZvI/SgL8i2YUjZ18A54VZhalT7kBcy5aWTSgqGhMksFkIOFsFQrLfcVVHef70oFdGaZWY/4bAKZfrh24eZbNaBBnomk5NiY7NrH5f2BQtKt3lI6iCpdP+RJdIhodfuqoo88E4beYd772izd3AuWL3pQPiG90IXaAH+PiHGXOdHE+mfShIaHQtKcaGeaNCbvFo8uZSXiuAWeWV3s6fazrCc6cMdW62mfLrnG9UfPMBr0dy7FjhBH8R32PYAu0i7QI6EI6T5pfJ2UDciCUFvhICyV0Xsz8Dleu78CvSeVUvlmns1nPo3qqp3qqp17Ui3pRr81BQOihDMdFyqTTcdKEb1IWHRORIGVopUyg42Im1CFJGi+MzXC3g12zsQshNWZCS3ho8AzaPNIKTdFSHPihpSwCJm6ezNMmO/CDTnZnU63F305iQnEPJoC3dBMZBWB7xhEDDuzYqigQzqBRaMKVyZhvoQibDjz2Wa/yi2CnELq1Wc1FDhTXQBRxyqp4K/nOPAHVPZrYwpid1r4EVPANerDNSdSHxZDQv9raWW9fXYMOorlikQNMBqg02KdORJ3sCYHJJOVXRrEgM9TbQqPcCpqnYhwDahbfXaOCNf3rrA0xZt2N1A2koEHxkdjVtfqfbeOeZ+NbiHlkI3r2AoPw6yLrLVVDYrZBeJtxPalE1ToCIzvJmeG2xmHiDsG4Dy1/Ak3Ln4Z+myzbG7mYrbVhliIjILzp2F9bqA6HpNUQmAz1vBpQ1u8oqttSRI4CFE2BJDCl1GFt3dC2Z0AUsde6xHtInWsYu52sn5GBTGRhIiZhKuZhPhZgIbKRw3L/OjLX3JySm9f/6/Rz9O/4dQBAU7CKAS5/uzsKmSDxF68D8NY+AtF5ABRYHgR8AGTETz0j+o6Wbd1l4diQhXIJMp+ONdEeJRxekOfk0P9HBpxIpGD4YpGMXG10BJB/HO2zwccmjV3Ng0GLDefosDkOQK6lEkEmXHfsfzXeIRhpl07G+NrHVsNbg89GLVtXAv9XEwcy7n6D0bBcrOp/Jc0aO6k/QvMwaBcFxZgee4DNgI+oNJwL6+Er9hg7Q5mwF3sy+4WzyNXUetxDI8hnVIc8YadlDaCGaSt6oAFkfuOl5C05kj0Ix36STz6FQ16Wu3EUTh9LjvLJBPI4av4Je6hgrr2fSkPvZJE3KUKhlbqJmIdBXzU9QxfrEjsgxfg4slqpdQIR1jaEYzIC47VOiy3aJO5AYBGS210knawHRg0m0ztxWGsrwF25aALpAlF6hQZYJoMaHuS3lPgx1ss40U50cT+g3VbgO5wNp9ASXE5t4HkBe2AufNnTCZSGldBYWIZW4gOcV6Dd9wj9gHPKH9tBRbbjjb3Dj8Ip3AVbTk/B8wL2wFz44jyBSKyE1n2CcU+SwxMSur9BykQAlDzGIo//4gQAE96EEIOHAoLUsArqMBO2Ge8hGrJDBuSBglA0GoIOkPPkGXqPGlET6sQNeAI+DN9J7+BPaEqanuZK86dF0FayDewPXUVPopfyD4xQRj/GQkahWCW2iL3iClPATGBOY85nrpPfma1MgkVj8Vkylj3rtGawe7KPG8TJ5JwzNzgPOS85n7gi7gxuqT1ib3KfcN9xG7lN3C4enefC68ObybvD6+Ijfh/+YH4qP4M/nX/R3xL0EuwIbcIY4WzhW1GYKG3MMtFm0R5Rheio6PGYUppNH+qkXvo3+g/6f8YVF7JH7Jx/axvH47zFp6E7/HdYi34o/S76Y/Sf6JJb47/Ef43/FZ8LvPnyCPnU8acUTIVY4ac4pcSUQqVGaVL6KkdPXKX8qYpJK0qbnNaetkC1SXVAdVR1TvVA9VHVrOpSI7VC7aeOTyfTp6UvU+9Wn1C/VbdIrzKSMrwZkzO2ZDylmqlF1HnU5dQn1HfUf2hxNCotncam5dDUNBPtOzqVzqWL6Rq6iT6F3ks/T79Kv8/QMSyM7xmDmUWZPzM9zD6WjnWb7WH/zvmCy+NO4w5yf+Il8SS8Il6It4D3b95O3uGHV9fv/BD/iyx91uqsS1nXsh5nvRaMEeCCkGCRYL/ginCMkCFEhDOEj87+fSK7Kvt29ouc5Tk3RHTRFNEaUbfoqOiC6AuxT0KVItLj0ivSX2X5shpZi2yR7Ljstuwf+Th5rnyq/C8FVeFQLFDcVVKVYqVV2absUf6kEqhKVB+qzquuqL5Q/aPWq63qOvVm9S71ZfUbTaLmFxpcQ2oOat26KN1VnV83X9enz9W/hDzQYmjAEG/4paHA8KHhiGEAToGpsAGuhpvgP4y7kPnIAeQn1IA+NTWbnpmPmx+bf7RQLVqLzeK3RCzLLJct9y3DVrXVZfVby6zV1ibrDOtc61LrWus563XrV9a32FhMgTVjH2C7sYvYVewO9g32FHuL/W7LGKjs9lVuEKGCqAL3B7KTeOCtG692dvU2RhCxt00LhPw7nZSnnY0q96VH7D7bzPnTLAogsyz2tktACK8f//Wjv34mQ1yAAKlrjdOLDno6gojXMwsLqJF6s88BEyHCV4HAXH1mqie3M/vByL5jtGbhYO0+yHP4+1JTvxiWo/Lu3C9m2r1j5sfq4zfBcAjW/+hig14evQJQlX0nObtOxCYFijAumqtyHg53jTPLD1uDYwM7KxKwGD2KyfhQFa44Ps5z9AE3njciWI0nJU6iQPlnq0IoFAfP5vSziBdJyDmVh7enKu7X7PSpNuuUnOnbkQorW72zYEba3zvb94mDSIgaXs2YokJ904jRav1uaorVXmaehkTGLdhQtyzHkrBDGZltPGUIq30rPVVUAS7qljQsUAjZ6kowPb1sdb4W+HjR8MFKmpoXB1Q559Rxr4iZAm+bafk5aBUZMB5ncFzmvFjoIEKkqY28pXNXsryZyriDt7IJUStBEgk1qzy/jsuIIDUjgKCVn4RivY/gRoWSWD+O4MpXJrRurnxpRdEf66VaE1uN6LzT43Cwhb3Rq2qsYkMsRNLyZHWrGLJVi2KBO7hnDxznTAxHdA2EPKTpgSJFT9hxGSIgtrqDUAzp5PETVYMuWfOzomvm4wRPuTID/2ZYIfk6J+UsQy20/O+x1HzAF3yn1e3kpmlzzM8zqiy+uRRL7rMDARIkBR0zaaon3aPeFdu2f+8BoOtyq3gbdc6+rj59u0EDD/ESXGXaVNXAy9vF6SeOH4HFy4ogSRt/sfEArAcJNzsmgO16dOVp3awZfUmuIH2nRlCTo4EBLgZWfddJYG6sr2vKcbu9GZ8/3IOKci1VrzYPN189hlcMLVB699Hj3cePRujhNJbX/R+oMEPLNiz+/yXpQw8AXRK6HTP5s38F//wupbEhRaoBlwHHES53xowfeXAxH3N/OmdGl7rSGbW8efoJkF4Z3NaEczDcJ91mWoozPltdjZW/BBYr1gCk9gY3cYb2pjdK2y0Ws2EUgK8GNG9xzPnU/TEeNW7+utZD/zJDdtWizUtY7uuS5gUsxEpRgTTZx2vZFbaBuH5VPsfT4EOIQsFNYW5Zz2Y7H0KS3jwaHsvLgWA9VMHV1Fsahq34LodXnizCRzkCvw0/VTf4Epnq9g8+QEEJ/E4/78j3FIujlfJ4mI0RPvSuWzlcgXBfYis0kVWaoOgffS1eXogZ/q3bbT/99/oVEgAmcMyzSUs+8wU2tgj//fvBv7amP68ZuBivvfubZVHUvQ75RFfv0VLYXGhTV7f9v6OtpaVFq/3G4fLT/yGghSWUZ1IXaDcuHCopK6wsuajQfW2elt1TavHQJfhBJrLA5ykVOti+5bROTFosaVFR19sI/zeys3LW1LNxYX8YwbhsFeN1hBVEgdYXwRjyh0kjtoAIi+ocZekI2j6hJezUs7eoig1xLBT3jIJt1IwbULA1X+/CdhBdmlC4eNudeKjHuCz0uEaQhAf3Jqhk3FMUorIMx9buLd93EviBYlcCt1Smh7FBat2BicNo5iJ9JDenR8O59UT92nvY/6FXHI2Q2fANnM+CeUy6CIGoRL9ErMRF+niUILOn1nN5iZbD165X3ANvFk1r2mRhRTHmP9ZevAluSf9CMs7ZijRfA7nYKUXOtFknlYoIDnpyx8PBvnkzMkamqocglcmBEEaeuXB5/ySK/L3EXxLt7v3s9H+jpNJxQ2RQk0N0Qgnwwl4gf4jCJQWDaOUv4FI4WE4NvsG2ChFCDzpg+MPl4Gq9GuYMv1rU/TSZyHyU/gM66mfeq7n8W+nCwv8jOpwap8O/jVQR0A/61NkN/ZgpaKcMXbCCm552caMh4RBkXPHWVR2JomTHS+RrVt0ATFhK8vBlG+H6SEAJx8V3CO72jYn1OefZJSJQRd3F8zlI/h0MoSwWacQIZsEJ0eBCNRBEhbEGfPuePOwbUizrO+iTCN7g7Rw5zq03yLCDEr5Te+a/PntkmHvVwFM1Vsq8tRYBAbhQzkRENfpjeNNVHRYJcj98N3HAaMIeShPhZlK8FawOArltpzWlAIbAUM8jSXPu3zXyxB8jqAylb+QUWEbxeqDCP9a3qOExPHSM7Z4g6iV5Wml2EFKCPKsklOFShFEVWvrEA7W/PipUa9K5ZU99hLTOSyedJ/GLxYH7/6Gdz+ZIm/J5CSNOLab9psAeqEpeWmrMfg/7iYsWIsSbxu4Ud7JuRJ5YuuJwwEGcFJPI7HejkYduQUxrYOEiXJ/O/sXsLwoHRjBahRQmhobcNLEzdOAV1gkLZAL3SIoV8xD9dcz5Buhg0AEeUpUMrBdm46RHPUb4U1V3C/4FSlBmu1NnOC8lthhePSCwFW9FBSviyddukb5kaqnhEZ9ui8XTOG9925VrdPp8W+gBPd/gOxRdJpMiHzKjw00IIMnkIdTjdh06LTE5rQ6wE+rQYGea/933QgX+zblnTX1e31kKH81xjuZK3C1TCIAIVndXicbJiGn5/QEfW3V0e2tRLG5tr5VX3ymVevTWp0NjePzXD3oV9FvGyKjtp7ZdhHyCo0Mev+95qhh6T4URuBWZ3avWxDLQrbBw3skd/OkokL03alaBVZu/38/Iv6fWByD5sSqCacXJ/sa3NvpbJWAr3rdbjVbrNDtwAId9hpqg9yYmgNR0NG75NrZnYFVzgv0wi+Bh/ua5AUGO/6PK+Sa6Db9uzxQ3PsancVvJpWoXQoT19CO5fzYu/vtF8KjYbf/zP80fxdM//2vwj5+fQTLu19q3sS2/JmdeGvYHtmorSfaKrJIgDKlaugxIoDnXdbKQjn4TwiM+cNRCqrDwLNNNbqHR8ItT79Uo7+BkShKIS7kL+ENTCol4uB8McfZI9sDjbC/L/FHwtI+XHm1mS/cMsc4Nu15PpXGlcw3L4iPuuUoZdg34TecFbIA16XJOkfyrftXzetoPL8chtjM5R0eiSI4ExPPB12Fyo1Jt2UBVA7JJM/tHDNFwwybrCXHJ65RpbtAT/Cv/qDVLJtVx4ax1oXIqe993qgoCIl/NQO3EEY7q2SltMSzXT490lpWXDSMSGUdG/hx2lruJs8ioERgUe0zWvpJ1eyKxHTYYzmU4kQc3doGyw/yWeWH6k2w/L6ZMZ8AI/mzdKm6VSStOsmQiL/ZAmNZmmcwaunBDvwtgzvTEwghc1DLxeKTvuuTX0BMSinb2LVVNDjZH07ndp5nrcgXdOa0Oanh38ErrRM3iAkPGWHSs64IOESRxs6wFnS68PyC4U5tx3G2Gn5uHWRKSPgsD0s3TYJSEx4tBMaFW/AS4xYiqMsWVBr+1BPYvzzSKZOXJWkUYhEF4cnEnCBuZarS832DaKNEZ0rCauwehVTGNCNp48HGWEUVWPGTYsJBFJ5LrFdEfR0/UIPonNI00pLV7oXqJlKNIOH/eINWxlR42JyjYxQ2MgTGZi7PS8/xchaifRFcaOxByVd52UHFOm9H1wfrqMJOyMHkT61w4at7L2w0q3x+3Kk9hTJIc7KWpS7ox4orep73p0sySWtqXg64TkVREloi3OYylh1dU+IDsVFbYDYH3LYI7vkkDi5COxvhOEMg1TWevnlkwiMWTAzBjolrWmwpzwYB/kterHMVwg7SOM0iF0alCkgpty9a6KllcznNmqJZO4/1rVv9VI2TIhiSfh+wa3m5fbXHdUgmInRndKwqZrGZkVLDRgFfVw5kNGg8XOErsTNJV4WSfh9UBc39VNFTtGPuYv3RT+R9p10rTlnGWkfY1vN1M23niR8VGrBn7ipJwsToOJHF5O3+otqMJ/RY+GcURNfgrm4KoW67rFbXYrGx1yOC2RDUlRbhX8BTP1GKaafZpzlBxXNctbVSJlxpLI7oxMZzn/VE1FrYF1k1ZJTiNA2/Hehs2NSI1TpziqXBGmvLmKdow5IWWENrsGUxcMdxrX41LjR+Y5UGbkQFkA7T1YfhWxbJcR/4MLuDiqAiBXGOkvpsmV4NIR7tLD74tn87WrlMLpvuoJ0Pnp5VPU7klvln5y1DoWuZ8VtiT/2a48ZTPtC5QhkOJaWEkjHCcGP4lOOATURrH1MJ2HFvJClz3EOvigXnFnpoZs/8YERXXU3rNlheSKY902JZhi3TPfMsq1eQ6W76BJ+vD/yVMpY20oZs6SKsYiVx1edfWXW9qtPoQBGbMtyNioT0hWqvhEIDuTYW8hbjVKf2BZV9m7QcXR8vgDq7aUILs4hHiBr2yQQ5Cx2EB2DKbsWNZofAV77AzGC6G7SmON6yEhwHpzg1/al7zXmOkKkTORCCdcKaWKRltdDMCZZS1a3Fcwivu/ktgZC3b8O21E778B/BlBPQYnSHEzcvjPBNflmbhc0sYtKB1eOaSxfKr7j5sXlZR/NsMOy81SxzET3xOr8vXCkzps2pzRzkFS5h/+QSzTWV/l6xAXRetZ4a5NutsMRIM8IxbmFLWOfMf6+v0nyDyxC288gZ0SJcDoTcZs7UyELazvDqxdGhfanZmgEc4qR4adJ+XtOAo7IUqJ8UfTs2dy+uUMEFf6N/CvuGf2bJt2dzi0fKyUPKhjEQPOd2kCZ0sSEB0jgNbwlUSWTP5nYemb4UWjhE3qIGiZZMW+z1WQY1lUWyZxYE6xcQlDGiPS3xRojHnimI2X9XSSDhf8Yz+5KEiWsFbBXEns7ZGIhJcoy72ZaGerpZvoYyvoyjwRAg0mHI/WrkXjoaKrEs4JsQODQhwRUiGAFVeQ+eVHmpqrMhreQhck0koSi/vgp9OzO2Lz+78f4f2RssdDh8v28ke6KX3Q8tTBUMIT0wUV5+EZcautW8m9lotjBy/uhIr69sW3ibpxeJkpeKPsoXpI/Odl77hJl2BD+b0chT4f8lScvHAe+mjiKIMPn8cRqdPT980oGKsWQ+ycbaWcOtrC0DFVAlyVmJ3tA7vxD9YWlKLTFujxHx4T6ZoEJQ3vez3gk+YFKacU9eJZnIhFWakMbOikDa8vm4R4E+KUU753FbKfavE48qAsa97bywBK7mQSimArI7qRSG3uDcWDAcvs0dHfj4KBcO84sxWlduDk2mBpVKPEQZbhdkTWChwt+ib7ZXiG/ZZXTe3svBmu+y/OXmhUp5YjsPNgW7zeT/gmgkIMvJCSd1Smx+rmtAh1JWyzKookK2agKf1D9pdNhXffIx0qjden2RZzYwXj42Zx8u+bMUSWVrZIS3aDKXkpZsx+iBO5HHgeYd+1BvGuKP/cXhMu5HgCopZyYJWbXO0JzX0rKpSmrcPBs5htkNc6ZP0/a+085CMeRKorTbBfFa3n1GkishVJdWPUT19Pbd3XeKmqYdJ501lUKZHroK7gOEGrygR0Ul50Y53kZOtDtirrtZ3CO50ZK2jabUgqJ2UalqHEHO9exmgZ1injup8ryvMxLWXPtuwBnGPG8fDluXUKIsHPghdcPX9uBPQdpXUGRBEtVQld68u2fSKIEiyVm48LH69OgMPFbJypG55tnHhdXNVSIEU75MzSqT8P+SmZ2WkkB9c5pSvV6RwfCOsd0zgsZKLy5F1zVmkIoBo96L/aR4r9edoYlaKSIJKVc1FYCiXQxd1hQ+hPsn6kdivmmrrhq1CAcKzUb6Tq9MPhY8NL+jFBCEViPJU13bvFogwmzDGBRq4hrwfj56fUsqZu71F2NLDzlPOQ2k6vEuUghHREaI1y0FWJKydwrBFgVwRUqG1MOXhDlhUwj9IWTOrbmORkZhadL6wzuA09m5oYR+q6r/R0EzzCuiIc8u6GSLq4mQxjEamaJLwCEMOhzzCre9Xmejvs5I0xfQuWoFOPPYUI1mNqfIZKmmCV3hEoKpqD+fB/RFVuE2ndvuwVxEgR/LNlgHDYTeeiz7XRk1QPQpbsGRk2L5U0oXRCJzreIM5PkDltyu0xBJ/EOi72jpwZRlGkIo0gAfCYM019pCuZgfe9EoXFrbP5NaGSlreizZyhgdY2WGPZR7Uz/pgCfqTpBeiB5Sa4moF3Z/tQzBe7GHzt6zaHuX+12xRr8miY6V9tpfdrHPvGkI8AS29gnAIt5cEvby6EHWJMD2cn9uDkMXyuFrTSoDVj5/kr7ga0jgXhPORjA4eigo3IYXZYvk/rQAkhCSzLjeUxuZXr+XjrHWPx+nB8FtekVP322T4rdwcx+53Sfvu2z8OW61UVeCJfCOBzQM2nN/JikD2wqSbYM7cmQPvwwjJNndADndMXBd2RDGN+Kd1j1gv73EdEOK/N2L//hwY9DP4cC4SHmdfW+utvbZdgkyn/NgWL8R2IyvQgEb3jeq9CmUEwUWzx44g2l9sMMG8+MAPDHJ4pkIEwxf7xQbavDDdISG/7U/CC6hCd3vg/fAn5vI+Lv79JfDGfUDXz7zqm0T+6F/Bf797Bv1xH8YhTKiF04mF0WAl+EFQOA4lDxaPJZAcJmPHVC6mFsYKUp0ZoQjQkpOJ8NFdDbiwQXEGZkomhs02M3uF0D2sCOJuEEJ7Nzgc1J3kUU9IQloGiBqhbMmByqqU+gsgEXuk2/ulYMWjQHUrNI0WvdR6b23BTAMiXTlcU+gN1it6PEeoK+GdQiLBwm70u4QYZBjYI1BJJ0X/0BKdOWyDSqAIDMeDbjyWlBuASONejVqhQpJPgzr2XSoDokICLEXWE96JBwA7z5aLCO8aAWPNUKexSh/eLev6U2Gg8zibiQmy+Aeg9EuR4o6ueItvkSAyt88D8emj+27usODzCaGBYKBCgL8vD7vTUzYtDtcnBe/IBtFmEQBSp/bAhdA8dZx8L5v930F6Cv8HdL9LJvtJUvvsz88WgBfnwUEAghzTOeUPc3OgcbzVl+9pHL3DHuT458W5GP1/fbWY13sGhWaGppJop27xf6P6tG/HN3025NfnrdaQ8RzIq0lp89uW9YnzUI7uhufPaUucRxanEiH2farRQHfobq0kHWp19GGnredTQeGnKKw1EaOMRK5OxZgW/YAUYtnprHFPTj/VLNVOaQxz32t3vdLHqfdeX3Br/UbOdDbQf+KRiTml2gltpEPE1o93LGSDO7f/j1j4V1dQ/wyWTnBABWKwIgWlWIYgWp0Tb8i3xzm/NUt3gnURpf2HjAXiu6siWTZfL0nLdfkcxEFCva0ZmYVLM0ncXCaEtvy7qqCV2jFN1wMzxJeTAtH6zsBp5Cm+R07FF5ovqOoKTCYpl4steK7QWmrCH6S9erPsNH1lbflJKpIkZEmkFlPe5LzohUKZXv2rOMxVi+9OBSV7bwkpkShULB50ktmclnzUgKtnhCg0OHqmD9FN3SKE/weLJnXi0tF4T4TRSDaxHJMiH9G8vGleWpY89AgWO4F5cSkebXtWop76lhUMTx/axIuYZ/dj/LzSuMfUSp+HpYu4NMb6BNyn4owkkGIpOGB1EA1wSe5R1Czl4fb2bW354HAR6+GTcu6vCHkL3K1bz5/HHhQFpuPp2Hn+OJOjEM+Wb+/ICWy3oX0bdMYcOQf+wQptHdmHLJiND1GR9bcLJXW6KoxWyiqQurKpHmAdk9ICNcFriMWurG3dG2zhWvBgQlZRbS92CMZrvNEZssnVkYj6ku0oj3gEzoDmFyEz/A1SwmgGfJCExOtOmDa1qnRVNTbLFMubPWrr9Sjbcc6CyCrw6DYceSPgbuSDiimqgQ8iuTVFlXYrAP3WCEkjsWnPVJLuDWQdxg1mObZ0IFtTR3DgBwb8eFxVGsPnBDgVm/OBwM2mQsgTG2x9rCAUByGUqJ743NIt647tebYlDph3Xg+Z0Ql2x3RrXK6G9G9zgMuEBV8U5WmXqz1yAVe6xufpX0G6GdnX0CDwAz/k2cpl4qVA5zAsdasKrQWGgz+lOrr20Lgq/AB8K0JgJ1SdjhZj9XE8xkGjOORcWucT5f3dlO6OpbY8x7QYg+x412kIsRPCW9QXmEFwSArBRmkTKQ9TCT9arubsKwumsmsJNK+cQbzKBe1F6/i+rh9PD7UdhSubD0PJ/DtDlY0MLCSfMlO+imlMiNxUnGrUGOFbPksyFEkjFTBgAtOTsulNfUaDeXLXjVGAYWSWDoFzNg+r2tDwzopBDbXIpMEbVhjWnfGmb+1ZSCMv6tj4zLpsxI0gVUZ1cph0IE5nwsxlHqR3GJ0fnc/pwewSdcIizNm1SWy2anr1EegN3/ZijJS49yFkjxqWla/8qKfzEMpNS5Z38h5Gc+T0cRQx6KX0vFeU6M7tEr+1L8mHQAhNJQah0RLzWCpjPNS0FWLJAxFbQhDVInWGusLc/HyxezsI9pwU6IKExF01L/UKueW/NDGxb02bnCnosWwlkMGd+4h+kIgT1ox3ZwD9MgJIE5bsMl1ha+29lpojpLfdufETR6/+SO6yN2RuBTMppiR/Pp6sJykplK1AYhb6IoUHe/kj58bnDy/aOelFvpog1jk9pKQvW2Q7Zsz6DuMSNgGIAbEKgMqIJuc9SmVIqdK6Xq3U+utVNfnWCjuOqtKq1FGuG4mItgAWCs7JKHxHn24zbErBZxuXIQp5u3WmmAfEy+YrTQgYAUWW4vkwORpXgKlm1mF1AJF52Al1RRPeYEGZYaYv9SGXPTiCPq8g6JKXas5CRAOhp6W6Y4wNUWQ+YpijJo2BIQ3bMKYH69OLlJfVbCEMI25gwUAAh9MxX+eoqEPFT7aKyWgM5XfxOLq7mmzhVsi3XXdo+6s2Vci2zkcxP6oa8d8C/s6YLlTcZmgsPbE909wJfFBwhDTjNOg2ZWF7gL2DNOWS4HLIyZ9Qvc0tBq0o74T3fs7IcXfbrq97r7gyjuqeqJQikJs+N9lWEFz3cTPKFQz42RPFWDpPtRpwnEDaKFOPQ1oHQZnwxSqcuN2LaHEhuI843IyID90g5NIbrcLI1VEhl4fj4juwIxQOWV6RnaI5tjxUuXiKiHx9SUt6w8KpTnTfmSE3lTYP20+1tjY5BtjzXfuKZUrTZaEhBuLxgCAhXfK9uP9abeZ+ZdqML3BjiNHMpeHeDC4l7AXKoQPZe4PBnGYQhckeT8QeK5KGiK/x0QIPn72ukhruQqkpadCMWlUaEQS6s3TNn4szwXxTASkvRKpZOvGzRCugAc3qgaLH1mIT7JAdu7Mz4WE3xs2Z2m9pNv9NhmQ9ABjuVuK5SDjXEIIJEtCJFRbBwgO8c3z6sBWbzhSPO+367o3MryFZgyztdr8CGwfbvaKXLv/TQaFWfDPS4vVe2VSMYcYqjtjq3LPn0DlDtj7ZGe44wOa2h4RNt6ePYa9bg0YXdaWNQVX51mT5ZElYkCtrvbrSPOiNrJyc2ffFYnZBI/KeRCO0/rXc1EqqYs4vF59qe4rS7qC9iMcL1TEQONp6NDz5IDAxOauVaddSjutK6WlWlPnODNcU2SlP8WistHUsZLxdPv3bwLmKyTUDEVqheQ8DQJe3r7LQymrox9PyfGLIOdNDXvrbYSjLSR0l43u5ynpk6EiSRMYCdzUYXl0gruIm5EPHeXR4gS7zUCgxIebsRqBgy6xWUUqDWQO9zUskkiTpBc11QZCBVyer+eIxNR05AbQtXO6DDdnjwbZ56JeySRz+PimVu70BfMkMuoFzOnK11kNhJxN+T0ZznViEZeFa7aQRhn1HpAGMYg2rK0uZNBp+qK6yiIUhE+wtwR99KPognXfefIv4mAnzcJKaD+xa2FZIbHOv6qj/kYiVe6EoFSUzC+7FdZL8gPvRnDETlUPdrk7WhTc7VhXxUvzPv2GwfiizEfaJByiev4gS5lCixMwrlPLxZhvyLVOxR0RMxTuKVWH8iqOQwyu2ZejA4t6qBlbY9siwKI8pQVcdaWF6ff+TODWfI3ppgoX9lE9ZuAzBVkghETfCnxPgEQs5mxWTqa0B7UfQaTRRVT7PiLKTYrN52lh9HRecQiDWW4Vw6CcxY0Y7r7/0OBnxM4cxouTDkybFA5cYTg+rOEWlrh28oiKmqPpVt8jZydSsPBgyV1ap23Z2gXuyjwjXCAqPokalAJhvB+xBShabO9ib/4jZvCrlF8qsNjBMzZaNLB4j4qjIJxGbGD217dnE1MsSdwEREkpQwIIwbKdXxHk49gF7TXEaxOdfrgfCpaLT0VxeJq/Vyki51J2o3SNnfwlYN+uMjh3698sr8w74wPWi9jZmzWWch5utMb+sVF1zKDDbDc9H0DoaLuS3Q3BawqkJf5SelWUBXMwFJpUAQRnRn5K147PFf/tl2L/JfOyecfkXIAThouyhHYxsvkviQ9eHz9n/5h9V1tHfhn+4+eTdxUXXfBXYktrPOFnzyUvfhBHGaxg/tPD6/Ab6wtEfwk/dvb+A0uz04QyPAwQ+8+hLl8EOcMH/Sf5zd0GL3adcLnIOHO8Vszcv+JDjP5JPax9OMcQDQlC//DYvipd+uK7sYzHVz1ku5WeL1v/7/SXNxQi/m36UFJFi7jKldIJavxa4XZ2vcv4giQcqCNyqx3hKsoHACqSnlS1WeCku4zn7kbwOGYqodD1wAO0bKxy8yvabXCx0VfepBZFUCbDVMvcT59APTYzhzapcctPdsrLyMrO5pKS8sqCQ/eULTmeDRq0qiIGN2BLzN5aAZC8macnHPwBSSlnls/qounpyOLiiogtBlJRVVi+vr3+wnVIBwci3RVA1+wRGxsRzoiPUvq5WjlWutddqnNmnT7LGpkjxM9EqGRi1OvDC6cmNGzesJ4i16zdtOWlpsdytOHH+3PmT1budWZCX1XdCIaO+HWbWoGIZsHYhjrOQwxE5E21/myYFefgu9kNAGIW9uV4/Jeqvl12VJs4iTYPgSjTwvRA8/EMk7unI4TiFC5kIFzjb4RB+/hCVW88QxJmtn/Csn643UhyLFWIhZnSeYjihRV1ODLQFqoxbLW5dnZWq6oY8ZUiN9Wqa+T8VBFhpzlhLEXnNUTjlkRUGAdsdcVVVClHxluimHVqQaq1o2s0ystdh/d8CzQODos2qqMcUTlDoZMY3HrlFqwgGsSFC6pEv4zTL8kqUZeJ2R0+mpZEXoe5icESzGDUYjoegyvr22MVYe2YpYMnhjW++ykIleTg7lYIiLrk/QQM1642LsCrlDKUzz5q22eXoMToPj/i3cL3kX0qZ51/uwHrYMV3hlILlTE7sjE9hX6qbDwjScw9rO8eU+nYH+CStYXzF+C/rHp795f5FPP+ygtd0LCGJeCRA5nKtXShV1FYq+jc4wzlsNBS2DusNH1BNfL4fN5veUYeK5DbtRUKyKpTfOuydgm9u//L4a6Ur9d/1eikiYADDg3x42oenpD+rmzHFBYbj9DSiTFbKUAF4XF1e6qnGvGij3wgquDglD35bwrAFNjVoZLqZUit7UazS/rHbk0r6crVavHfXeO6HLtEVdsd3u6UuN9yCRJ71tdvCjkCfz6MJ+En7fNRonsSNZTjIJqmnrDlweGI35pb0HiLA4dFw1vAsglOzGHH1MpSFkPkD0fvarb83owDDMb6xQoeCthGIcazV79tC1TokDgPYJ7X6oaLESbDQTA+rkQ9X7JIOtHQmm7GR2A7nIxqC5vkEX6vyBiAjTVeFiBJxm9by9i5x9/wcrMz82jg2UyexeVDb6ek2WBxoUcSg8ktwBdd7gVNRYmVeUlLtSQLGdwKWHYxymjUi64oJ0mnDIuO8T7HzVMDVxnvc8NnOCmYf71SOaMtDjxtC4iRQw7fEqyGQheHHReEQD0ukDw5y1WJ5xHIXyV8IuD7UrSZ13o145N56pp0EkvRVNm/xa+xpAsYbAUe3AsXjVlJi7dQwOx4xy2qGTGEsueNMBGFSNxoZ6yVzdlYD7vzYJwE00KUxwB9g3dYEPJIxjIAU6t6woQ4LO169VcOqAqK+d4vAxfExZvQm5E64EQWLYXFwYjMIzH6lb0x1Rdw8OvCWcZSGR1jPd1MXSpxLsh8Jaqhrq91667t4ivYTklZn3bgClyDVcvOntgF88xgnCMInFFphw8PDoTO8Wx6okFW6ReNPcd6gFSv+dTbyTii1gcbWDAXHWEvqWN3J/fIMj9mpRj9WSqKHwROxmBkLgm/0LmLJbNBe4PH8nR1zBZGCbx52ejnqnScisyFglh+36lD8zgWJzdCGvhi8Z0HVUrtRGYQMMmKZNga0dSQilpL4GDQ5aOLVGR3K9tWjmR2CqBvhEt9NWUwB+vKVdWtLJuX6+kIEm2IbC7ZKg2f63cTEcXfSKPhqo1DbRAtSY8cRueg4d9w8QUdx/+IomldpaxEkpOQDpw4aro/aJBmNzpkiYupcz1lvygEvLr6bPN8woIzq+8tH/AiTQb6tb4Zgi6eLysqnYyypV+JENxG1yy12WksrEikGyR3Jq2y/BzE51mGgLfUq6fGM66gjHqJ6xVN+TJMqrVGnqOjz4y+3uTXMglnnJI7FWnUWtIkbYq5U/O0QWNb0eL2mrnTNRWNX1VncEhsDEcnCgjV2d901uhXUZDhY4mAiTPQYQFc9Q2xJDwg696o9V6EobFmL/I5VZsSfma6squYO4aDg40S5chMb2bSXZU36Z0VnbYR1sXVsuMo0t60SpIE4KouY3O8LDvMxiWLp78TZqJCmQKcQihtlMKdC2BQxOvKUiaksjqJhZZ6blk02mBPLR/WAlq6crty68KTh5k7+eSn707l0ls8Q8yXOjrq4mPL6chZGgRbmUWMizLl9ZKOaMxk2R6zJuY1xDGAxDmqyDS4A5vFcZEqfDUwbWWle0dL0TxqBbDNekpWyQPuE7I/lfhe5DCtb8uRYE2K4jIUy6UZzxhu1oFxtoIFcCt3ItfCTI0PEMIiFQotIZhAomVha4CWj8gVfelieAlVTojxFSpeTDSkjU2gNmsopVUqxGIorL7vKy1BeoiEDyBWJIgCeT3xB0TValVJ26a3KKTzulC5P8fJLtIwBKo8yketpXPsdtI02vjePjrmZHicVVERmK72V6O3fX6gnlsSb2nP4FHFX6pPxTb8eH3U7FTOuFSQHaNkDUIUVBn2h7w6eDRuxvEdHe3zVdXA7eOY+6sktmOMhuCABEgxeMkbZfCKZQDy/WcSG3HZMCWafG5t/K6cSAhOQz3Xy6Ew+quRmJnt0DpPXfAqapr+/LLgwgcvEcM3CrChyW9QN6YQTHxtYzVZM+kFFQP7X+Gr616LO1TWKzJOkuIYNahYFuluj5ND9f7muiP/mBI3LPxM9IPayEm0AFD6FRLLo5mOynhRrV2zpCxxObCkO/H07pLvlP6SH2YtvtvTJ8d4TlkH44ArB9XcIfn37SgY8gMMfC2iNB5ZgGK/M3Nutmm5g68ae7aJnrn+V6Cld+TQP8AFHYcn/1DZcs9OsFFUry4fD4G0JMcK/1cG8D8GUgB3YZVCpNmSSOBcCuR9i3+b5ULnUW4vH5HNaP9ivgA98I1Ezaf9XcPpMVMka3P8Z/BHcXT9ovpo5REH0Ldms6RsxeXm664nKbBOAU83U5B1bz6zGY8O4oY0EjJ+VF/Lvb0JaKXGmB4J/gp+GXGv2fjkIyP3NIJ0Tw4Prgd6xTaKstE4nRWCde+EnNE5rn9MwYVHeDKvR+wiSSA4+dr4kSoVAsDhXKNGVitLQNXLCHoOZBrJwPZJsJWSFCU+ZUhFWq02CcVo4GAogSKuMXmULZEVmhyzI8LgCOc/8u8a0FHguY+71UdAh99i4MbBEPD8OVwYseXu3aCLBFEpH1A6ldUqQzxV2XiEpJ838aJrq+zw5lrUHNM0OwsjOW65q9rK+MpJHg9aEfi+9oihWSFm7vFUcCKdE0dWtcIv6f/z9X/vCSJGGMXpAy3y2vvbQP0qqeOLOU+fneydG8a4nlh1eDjXeNS/dzbco7vh0zj4wGtLtCzdpFpTMsiUpPcXO2bGtBvpObJnMMFgUjd3pERnF1tXppET+wLk0c/PC2yYmI4xGogcdPWMzskJWyQ4bn4DBa7wOOS0uyHyvKpmrZRPVKsA/bPIBKyB/gCRkpEd6zgI7fNBMjJi8YvmaU9m4JHOfnTO+x7j3XAw/M7B8R+ebPNU85766sKtD4knJqb5GLxbprgT8dNcFRZN4mSr6LrqPp03ZHYxyI1Q2nMrNHIwJeuiD3Eq9kW4aGd4IhGteqU7n2XCnwJvlQGEePdMCf3IkLm40CyNUoXMtP4nubL9BiK2MyPmgq0nScz5qIHzgJdGVxJH2t7cBD7NHEAQ1xdkJSZ4r6lMwL8n0iUkmP4uZpgO0lXsoUXtV4B3ul4MpnO5nXYmMYXkp01vZywfwTL44kE8H061lfrgYu5pP6qvEboQ7wWj1PsmGQS2wn1cjz6ndpr418/7+ero/X/jblavTdMjTyfr/n0KEfVOIpBZimqjYiL+fuvU0BOrb7GDWxf26cEQuDFZyLqmegbSOQJpEPakbC/eAP6TUjxTJVKKrXfUedy9B1L3zA82uliavzQ7FUMgnL7Yfzluudc4DN+s/GRaH/E+tkSp1mmZagrKWNBmLoHjlnuWj9mWB6h4/Cy9spJI9uvaQbp37uZVmmndXA+e+ar525bzIV+ydAMRIvFEZFMF852KjXA2nB2AuD6H9Apjh/vHtehE9lc3HHm6D7YevCQuI1BfECucGjdoXeUjKCIU3ZZYzJTPCAReURQ9uHForPEQidCXnK+KFIaa48AsT0Flmica3lNfg0MEspb7jhIdjdI16bnnERgzXA3NhQzmL++EsKsC3oi8+ExzL+rkbl3A5Eb828H2UXdvH7aJM13tEzte9III9C7FwgfaA/GdifUgUfXTR/Cx21Se2GBS8wdeaQL4ElwHPBU282czsJyn50WOwY+s3yApqSJVcpE64BC9M/ClBpPaVz88xteWMGa9eyapWjIt+vy9Mt/SBSfNSfVAwE2SilEK4Vju42k/BIgiE6gM5nXQOh0AJToKQcB1IaBaQx6lBqNdUUCG6MNXUhHeNpByR3JJ3wmtt+fL3TMW0euIeXuvOxdOpGSxoyM8Ce+o6p8sA0RYVUAZkWkWLeTIb4hrERKGRkVEC096U0IYZhN9g0igsFKHInSAX5vfFe6pFmoCYtoUOYsApSnSVJ80ceWkBXciuFoiGNATFILZFUS0BpdJdtZOUGhllGKaOArxSG0JtYMZwxBAcZqsbc+7Am7BlOZ3WYOjsYTxJrFQZC6asrXomqgGb8URnNuJOFof9AlzNFbXoeJtMwOPNAUYGCFTyE1KGImJFd8pgQJnnYTsvi1cvEEMhYPE0Qpq5ClA4bVHAxayxwRg0YRguT4ARmudtzhhtdzyUeifxTVYbjj37WXEy1vQ5I+/TWaO23qjVoO50lJfKdRLizldZ6RPUdUP3hNZw4Hdq3W0CCHkLEa/dwO1TqOmqUWtgothulxa1n+T5uQplHYhCe17uXz1b9syL67ygl2y8OlHrXpWsVYyXp+5/BlYw2SrLeOcaw0sdel8muiG/XMKWuTb4aGHf7HUr/Gy7KBLwDd7D2QLHSJTCeiLQ8lF0hUG1YorlihuX6+E1NoBdsKtRc6IyX36DrfhVR5DNUtt2FaYqZYpJI2VT4O3wFsfyZga17UXJWiAD3ptaOpIdyroS9Q6i+3zX05iUJ0nK8haxlTBietnSzYLdo5HVthv7uo7HGnMtcBg8k3Z2mqQ0ugsa6sQ2JsHFhDEPFTaNhK6pbqSPFXWT1FMcDwrlcey1MNV1bYzy3Sk94PFzKw96PkVI6rMmC2swFsZpuDUNju7yKCySi3ziJnTK2XBIRThDnGqbOcE0iOlOQTRpNDYMG9OqFsGLpHRQpvMqPXcklcBLfeTCrRSda9tJomzpwNEgAXlYm66MD79BweTlQoaEFKiEmNXNYBLF1kyerq/Jsi93iAX3VwwAu9OMmLlrYc1QDy0sWah9SEJEiUJtqvmB6HjO7/OHrPLcadU8FrbYZmUNdeYwBvkse5j4NaJMAJNYZL/R7Cwfl8/TMOXFxkFREr8/CeU54bkCwIChgSSzMlQYiAhQzCWaSNEamwB+bxh6fcI9SGYJcXZ5jpSiOt8OAestzoGEfqkDPVcim05Trp4F3HiwLvS41EFarQksJk2Echo553XEFj79xz1n0iobFwVTQnPmgJsBJ2ctFC8wJxYouK1NdhHex9GwCnVDvdfepJts9CFKhawYMeTM572GVEG6pg/f/zl00s4jlyJHw79+PK7TEfRIZCwx5eh5QomZQ79ygZV8wtgzwEhHRTbk0kuh5JYnQRYbPps7UD0AT94W1cBp79Ed0bfpkif9iAbdAWTD3PMunvD2OSsffeI2Txti1fDW9AmyE+zoE330wXcjtLbT0U2/Zh+FRxFchpvp5iw6hQ5FK/a9iOnkFvFt7hmRrSevP/vCPzhS9rN6FpZ2BVM1YnqXfZ80qbx6qbPQR6WfXF2YriAy1rTJfsxmd6dnqxZcZFoKXbaiiDRlWbHU39rSsgkvumRrW8+C79mYHa/4IsZt7dWF8gIJ41EhngEAxfTu1EJZZ6WdObmPDdU27+oNL+piy+9Gs3DQukrU511aGWUj9YcYt3X5U05anS0gpOxb0PjgnfkH+iy4ICGMXXvV47a8wjXXZPNNv1aMPxIVFZgKM9IDOczViagz8aaRqtZyUI4MY9xX1zqFvHLOMNT60912HJspHak28GfdMKIE8QihmRu4fWp4AB6UC1bG1/J4gFZXaWDEU3pg1bbm1/KtzuZS41YcaLRji9onlltjiHzTUMei3e33a9rPxXx/E3XefJe6LI2tYpzsUJ2LFoCYEeFxRrlgZPz7JSvy6qpdAq9ts4dQk21Sj8D1YxJegoWLA3DwPWAPAIJu4HTGEvIFfmM+S+DCytKwCLYs5KON9w2ZLPIQFiXi13vjdmUQLzH+HXE0rcZG1tbWoaHr1ZzNCejYIK+yiIbjMS/gfeLjYyrSxmlugBQCd2XuINcQ4mlWvHG7M5/6R0X65i+hZXj5UJQFloY1++D59hiHl5TqyqBC2HYEJjCxYbGlpZDYxenE2HSfP3zS9jZAx/SuE6rj5WrYTXuM+ZcY63RemmTUb1pv5Xz7J4bgG5qVIuH0Czjvt8QeYJlmX35QQgSThr4ja0UySoxg2BBve5xYoSwpqzn1lWSp/quEFMU3moyQpr+670JGeesS/4tIF4yRoAGaIMDYTRsAH/BhI4bU3rnQVwaKbYwAz6UD2GKPseQp/DQDGUK/M6sshtqp/ehC//Vl1advD+fK3W+//dYLbX34QLgjPvUuAvrPHp7uVPjE955R6P/NtbiraScNdD/OFrKj+d76nS71Dv0SEXgK7VrbQTxCzc2icFuFqWj5SHmEYhc2NsMdGSRk7uXZOKaZeFQ7AamdC+O7wBuHrMKLTSFMxlg0QR97H3E4okcS6Phuj/E1NuKDoaKp2Scid0xkPVaHSNFD//g34ixjxhSiJadFgO1EzhLlIDHBzGtUiG/2Gg1bcpvyGJGWDbsXjyzOQIZkTzMOBdqbO0SHx2dX4W7leFmPwcaYqmW3oAviTL2lC2kBWmKCX5GShHkrJX3Qsl/sBTzigoaav5UWhMy4FRfyAgKIhwOwJzHn3LlCdAH1GePGaHodkSRMgux7Ni5pAiX3IClDCehOBvGzoqlOBux+PsB9nhQXtrzCrEcUD3SVK4De1jm4JU6SOyL/J7sA+cNp+VHPgBnxlCqgddAc+qhL8dgSUaH5ZLGAb0I5DbbPQxlkm3oBmmON2DYhuEaF0baSfRNCIWEaz03GZYW7l4q17j/lJucquJwDcZqVdITsNISpuiOFXxMvhFX3n3JTd91mx9ChNZoZz+4N3FHdiVv/CFAKshuxKrot4TcSrsOyBgCfXHkrkDlKAnI7Q+gjrkDmJ0Irk1PI7lYSRFvS4RMEcWMW5AmasdGfkZrjMvwQAzF+++ZY28XH18fbdV9nTBozXaZ8VvKcGSFbfPJ5hDnvs5UvlpUWxzt0RDFBbJw+Uz4frnNowAu8fPJ4N7uvqHACzJiJMIxFhgYECIHwM2K04xxBrC1be3vndtQ5LYCnxDDW7hjsqHReTCmUGwvtOlkyv7ClAXf+7CRbuh1CBN1DRlahbf2DpMfPPGJcb+8vkQg9zzHLPpR9xNt0Hp/HZYpPfzWqQHlFufRs2tR0X4xmD6pPX7p46czhB3ltdHqbbdFNFyMf5wJSAIHg9wUqAwKhgC8QCZlv2jxcHe2nTq1tfZMugl42xUljM56+v4VK85tG7nAqTaIrPyqXw9Y6RO8MGX7pqo6VzrX4oGFjDiawb1Rw/g1NieSWCHi6/DKBxdSZVCBR+cJe2ZvzNXxaJfn4eKjro+P//BDzAxIi4Jjin8HBy8k79Qvot0gLLCwtptSZP+TkP0P9/yb5H1KHvppwOoxZ1kx+1i2O2rrk7lCJyypfYOW6dRfPasq6BHSZrbbQGta/1TO8OVkm+uuOnAOxGultBnARdqq0NB6989d4Re9GDBSBvR8yH5i8qou4/q2eq9/1TttNtyfLODWm+ggM3SESRl+FOvPHqj5tzeN0map3DMQy7jIggV7tXDsFVq86DXVbJfkf233EYKdhN/bePds0uJDrNAAIHBrweM/RRgxzOlZ2+P/haL51Qv9wymJ5CuminXU8ez6IIFqbml7gc+lLwseppaeNch/74YNilH4vBdPaR4za79gKn0BoKsDE4sLO5tXWljlu/FydkjJ8EWlxXR0xcdsOO42/jfYWcxR51n6HBVhTE8UoBo2/WXTXhMX4iMD1lFZbGJbb+gll+er8dTf5HFo5fcYf/b/M4J8RQBqtGZgwXHupJ19v/4g0ThqHmial0e2q4QCxWyQlZddMTBBmANNluVBblabttmBW18Vw73CnsycSjqQ8w7w+Aq52ABhVDmkQw2bY0vL98wdhI4BK8EmRudoscqQdSJcLPfu9PS9RhHdDhasX530nEi26lHSw5pP31qaUgLkVLXt2n4bppxMa6ADmhEXcclP74KJnptrgfbeV5W/ofmGtPjJD9w9YkwhYNgsnxcdzIqPUdV5YByVJJc5AIuX87LVxtVMa2uvj1KVDp0IENejQswI0N4/TBWcqiDB823MZuwwLUxqeT0EtOvKCuKiez5SXmwe9rj5HpG1Z6k52GaZ+xg+HJx9YMZTsGh+4yLyu37Yi6pZOotz28aLGvcCJl0fq6zsxkXHfmzB8o1SsoH8TN4OJyKq/ifsbuznzqwSjkDaLARh6DJqqK77V9OK1K87j7sEZnH3DsnhX98A3LIv7uB9AGIQ5FhO89FwFPDLxlf3XFiuTvGwLWez4y9hFlJY/AviOdPgKfEZ3RquR/vvNwub/ozqsSExAnhOaeqXdCrWByeOBTOC7iXxr1I5+DWbD+eEG+G88Wg9af11Jg3zIaY0R1el8eQNxaTajnrkZdWRiYzlNtLR7d52CzrxnHnDEMczC53pe0N2LM8o9GKdyZjVgISdo/P9I0lgntUY3cWKU8WgX8TavpfsDJ85mL2hJ/kgrdIO83USrqTnZdqTIISIYYp79U1M1N5Mz4HHAm47591d/XVenk21Zxnac9PVOCVb0RqvXe9jvEX1Vi2OeOs/OpsH7qEIE26Ib5oQONXkXimGvimMfj0zOvZijw+V6dTg9ttnuXoB5UeeImsJS3cChra4FmqxKvMwN6uIlsRLthCjL7+425wXnW01xPI1iHD3L2iOHPgbHmjw2u5x5Ttm0Jb06NtYXmvP9lzOpD1SuNlK85tQsz0decg80j7jXjEflKUNmF6JN+OnfYKDV6TkIMKVgcLpExJFCzbDR3okxvt5vNUrtHXa7W5Gbd2DGhOML7n8C/o4YRYQNG11xw0BQHXBYY132C6xDt9X5m5RAxMu64qwCC/CHACrHK8a5/wz6/VIxWGoCKB2d44JKW1UXVE7oQCIkst3vaSHO7bucC91IBdEUuwSUFwr27sApQ+dem4dcGZ+XSWtbVtpyu2kFQk+g6BVBUWhE+5oGv/l4Q1Y2cglolCN+TszY2MuLkCGKmttvL8rR3iboCEYhIYk+e/XyTqPyUkYVtijPPZYczYffaav/fG+bse/fIVMPGOFyqVgwQHSIDGn+RC1u42/Hbm9wdCxgyPySqi/D0DQ+NnK2f76nWceV1IIM7qNEFfCJh8TQPeMkMfShY1TuCXXuDwZmy9Cxt9pK3qvWFplG+u9rrtRLaVMMI6ytkvon5D5K8uTc49Zx8fJCpkKVrniFawkR6HQd7/2fH94lznetOBN/zc7CR7xi5/zzfQe1EoQ/vFSWc67XfTriM7WvecQsBfAC10SeZBI7I31OeKslEtTQiFVs6DAv2b+BS942bxQrhZEsI50GFHmWKFgi7Lx2TRyK///PXIC/UWf0Dyhg//65LpH+lGEIy9cY/hOj0noVwck71A4B3oG/uFgal5/v28hHBgvwHoq/ECibJqT1nnIxZvXeGzWODA96v1cRQM9st93+glb78o54oD2bQu17pqBYfJVj4lRO98BBq01Kq7ZH/ZjO9zoZ+KEuhgJfY47ciSgwMTW0zonP5gGBI2kpDXy7hfBlHYvUVsvRTEfPj1H7uFd8r+uGNgJXsJ/3xbnBpFIT71Yrhc4I2QzDClwxof4QdUyU66giZYsmx4tb8o1Hq73uQmepLWKCHJhR8KF3GFEGIlFmbTHRq8VbfhoK50NJfN7u9N740JOXBwKrbtGp5raUigycLzEdwpaxGtFVO0N9xxo6m3En2w0CnbsQmyGUQomH6Y1zmh+0Plo+aoatYzteon1u2ZJIMeOKCaHr716zUDqWYeWoRj62ggzV6e693WVLQ8xEGX26sUpwFcfwyynWsU21zXzSQy503TDl0HjEMLhFSTMHt01dQSg42uO8Y7p+u7oOUHLWnoYau+wVzs0cDT9dRIiraQwPnnwdCwjewZvWm3/0FGIaOOIbddA+Oxf7EpIG/cvLcH8I5bG2BqUQkoCyEDxbMnkd8lJ2ns6D0F/E1X1Te2s9SG3kDsXBIDp1uGPK/c7ZyVnLJGBrSJLQhZa35RSQQv+7gExoSVe6YtEBaPM1SU0tG/RF0XNusrhxuL+2vvXGOyz9O1CIyLCwO99q5oLzRtuMeR4LGHUwxYiNZiQp3GvRO3Tk6GKG9nv3LGkzDxzKQpsynqY84v4cokQUS8srK73vvIIGcBB7QnTFpVkdXDKiiVUuVhF3IdmOvRMPWBE9Khv2RdGHl7go6MExhDUpXdGSbpqocHYCyasw2dln4SNsy0AcXfXr3NMjcW71lhOWLPdO/l3lVXTm+1XzzRuhmPjG59gmREB4hQbD8WpQPCdyWXVSnfbOggPpc3Pj04Vv1WWuy31+vYun2x5i51l3xW4hDJUulRTJcPYf656KPKaywb41qR0KvdZIu98qCksTsgFamopNElhBGEak03D6T8kcLWuMJh55/yXxkO9EjmaIshrdX/GbmQVR7C53Mn9YNCpl/Zbrr1/eVlVjfLHhWJ2JGSGUwL6pmrFL+zKPfNJRklRaq1ET6qWCVY3Sz50Pts5J8JNalm4Qp2iCM6083ehadZj7rSmwb5pl+ZhnEXnQ1YlDzUkIDuUrJ4NxT1M1AKd9CW0c50UIE+oHzKeEI6td6lgLp9aj84mSo6TU83ISAIWamEY/tU8cqm75MSrF9/hJhk6JQ/Q0X36bbcOKDjiF8slghJQQ9S4Rc/dDJDxJI2JabfMwcT3X1o1IPoAdQ26kAQ5dbLBVkrLQNNo0QRnrh3rCvVcZvA/jbSpUNm0ZWGo7pjvylsUfAS6aN7957c23P2mIA8y4HwpFaVZ5MY8i7kNDn+pvN3jzG9BCBWv4z1uCBhdit3PelMNt6/mqDKIq3ln1XEeMyas7mFSC5Lm2jE5JgKrMeaRNw9RJp4m61eyvmZxRazD9pnbMEGo/xINxtW2ELGAo12pGbIPjNYt6QZQ1FzpCcMGK8bwlItdSSSFQfsAX95yC7ilL72bUIc9C6VQ73ryIwt2cqLDM5WFChhyUr0abqg048rUksL5Y+XC/7c59477nB0nRWV7bWOsWWUCJy6I4dBGrvelYPLXc66ljhkGjQui1XM3giSGT6gOW79+AzooiY6OtbxjPi4X5opWLfL6zvtnrusrMBuzeLOPqRqUrtq8zq4pp7rPPZu5xW2Ch1kCdO3X20pX3//f/4x+fPG90eoNBr9vre6vdvqTphqGblDHbi/6buzrN1OSYkKAFNpNm7fzX0vy3yfcOf30lKq5ak4aSLEs9sX3Ru+y0Ws2zZ///13lEzzjPdiVSLsBzL9JeUJRf6aPz2W7a8UwzFkgnU0u1P9PUwPBaoF8Xd8hM7ThwkNdUo/AT4DbzaRkO4aw2R/LLVEhDekfpZKVQUUXEF3ApZPLu1p2zk9PTs84wqxu4FKNLGZwqw16R6R6VHeBSSSGERLdf7IeyhKMOSz1OqfOlmz+1uyOHbBrifcO9Lvaru6y0Zu9+CRhBRlyCjuxGIhlvNqMpsMiAkq3XXbGYKrSNC5HBEo9Y0FMfRS5vHzNzj45Ha49C4AN//8SZfv9yDbiwh7NPRU/f90/DajBjfe2puE2Tkkg/WjI22GVKI83NbTO7106XzrCUI0IKlH6uvl2faV5WdwsjUm5cgRBQpMlosSMuw3gYAWOUjiumzA6o+H2AXEMpzEMqOpHxBp4ZMczDdaTC+05TXkOo/3NjQU8dguPM6O2TvzBLaCprGhOXr29xUGDZfIGBGMLIg++MejR3sCJdV6V6bKdl5SYOoueDHqXzlilXm+RJUI+dpbYI4cANEEeOE29audUSaPl0xj3hNVTfZ9BCB+b2Ma6nCzu04AwuI4VMoTp9EDIpnI4FnfL6C3j1WN41UslGEGfW+9I4ewy/SHcy6CFsitpn6ZvTi+qbz0YLHTnFKkZbLcF7aPn1Jt0MZDciVqYHFx0N4V5a0Fm25FSjIjvm0CqsQEapASb4I0ucc9xVL7rt2kCQHYKbpvSZKrZitosy/TdPPPPbXI4E8uztwvUy+5T2LhUGs1bW0hB1VP488xu1ATh8ZxTaJRKqud/H2N3EC9pOwiVjkN6c3+r7ggBAvjz3W7tGrAq+F3a2kPIKAMAvHbL7xfa8t7etqCuYfE5bTy0AgMESGOIsrzqtpsDWNRiwX3zvvIIVkKFAruPIoFG6HqCE+F5hggpQP4pAOVxacYtEr4BYWXw6pPCIvaN+LCLTRI5YwN8vKpZk9SOx+BiATgPU54IgNEyfLYlrrLkNFWowOcnw1H6lRsqWeZoEDnJyHccurMQvS1zH2cx6LaKKlkjjgT7K7AHS92ChGuu11/d0hSMApdQ8G7W1Z67TmcvCNAAE6eCXK/O0dtnRmkSn/eqkXyPeW5mTI91q/UWUhgvSBmLsvHdZGrmaCHvWLGtsWiPzGWlPmuVuxG6Om1sjk5UP9ttNt3Y6sXeX3ES6DXFiR1pbYaWf+/bDiXW/uoLRiJnZZnMqeSKzdziUMGMbeqzhFkBygKk3CLGTjAsWpFBfiZSw7/dHomLvB4mKT+RI3cajHPBe7Xw+y2HcWF94vX49yjdPdT5YvVtKrs1383+Wl21sTZeETL7tf5TmHt97lpMQxRjvhjjue6xAj8p0yZN0bZns6R9iBybUi66YnL92wsmtbpl7Yc45+RrMeO9S+/QRd1Kby4Rf1Hhptet1TkytLNs9ubb+COP3JDZHBvt4BwDZi0ZO8Zy5nFgv1tPWaGRo5xh3aCu9IzQIB/CQxIfFMiMM+rAedHpHsGSpFV3hTFPsPcYfjck/5mBAcbIc5IaAt/ZxEaJsF4URs5eEQ49NFy7ZuYWPksmEn6bFlcXo1O06gog+ESKod4SRbo9w8HTfJlezVb5v2k3cr10lAqSaKYK0yi1CdCtJeLTxtwjTwTMiQjs7WDTeKBGji4JAnHi8P03kAeOkJbFSNApYCVE8LeGY3ZfDamFKnkFaai2izkwZqHJh7Xr3pT/tQ2S3nkTdg8LoiSqO9SDzcUGp30cCK3dIHiF6obJC3+vLcr79E8gNwTnK0C0Ji2okk7sarVXK+qYZeetab3kL/kMRtaKgYnplu0i8xeqkkKoFjqakt817GTqLXMTRc73aabWKtl3gt737Ab0uo+iucv82M+pYTF2xOFh7M6o5OaOsVm1iVeHcqwh6LRdjyN4iVlc8d39fRYeVd5rkb3D7wGLR5r4iblTzn/u4GYX5zvTbjP2rfIT/F04uj+efqCsCanweeuE/r7Q/5MBKDjeM94I/Sd+Vq1kCYfa16zf+P7P090uryG7eqvbFqoOH5K8V00y/787dGve0un4t9NJgibDu82o1atBlhZnMZtCuyY+meVLoe93uTzFNW1yayhPMQP0j80xHmGGW2Wbqbnc43xsfvwKLCwW8b07HB9NSX3j1MYUfNa11azuLtZlj+v9FqbJi5FeAt/xzzHFJcVrIeBKNB+k94LpL8fGT0rs4hQgTYZawbX10FM8Ljuvup4+95KRTTqtU5ZLL6HgKK6KoYoorYawkyVKMk2q8CSZKky4DFQ0dQyYmFjYOLh6+LAJC2XKIiElIycgpKKmoaWjp6EEMYEaIPfsOHDqK0SAq6i66iKmhXbK5XrVxwEGv0alU7kbpXohOV4NGMDQgxGWWKrJSsYL6MRXyu0QWVjZ2Dk4ubh5ePn4BQSFhLA4vQiCSyKJib7ASjJ704y7l1WRcwAknnVpTxn+PFVYqUmyV1dZYa531Nthok8222Gqb7XbYaZfd9thrn/0OKFGqTLkKlapaLcYtr/3mJz/7vWoHHXLYETWOOua4E0465bQzzjrnvAtn9CcnlITG6PNM84lO+ghX7NTGiEQmVx83SEzaVLZTnn7XR5vQWp/qPPvNqO+3OjqPVLjJdzVqSaqZ0VQD9Y87H7Lnqd3t1UVQgA5o7b071U7qdq6t+sfFZE8XRnhaqNUt1R+9pQNJq4+snq/v7l7sHmxsOtsDd39M1T0ppcrLFHx2f/PicdBdszVhvaqlOkNfSdXOye/NvIKm2WK4UgcO1/NBB9OFAB1QE/ImvQ1X3VQ/pV6vR6phk/6jHWSs99pqqsBUo9y8ScQKPF2Y6RQ2dxi45MRRIy42+c3D3TCdTbGbhZv1g9XD+aBB7V239Dl1yIWNEm3AyCZGYKMpPDwx6Vx0W0fWl5v3jtU/2zpposSmthGy9fxgrne62hGHev6NrSnR4aFaSAn0dla06H1RifVyIMDAbvOKze2076y8eu++yxk294WcurckHiMN+o606pV7jZ6NvxPN8a+KTGa6pSrCbgXd6sONSgK1HuWjDwJTQcZm7A40BmtsYzqtn422Kvf4C8Vv6+X8v7///sE68avHU6/m78d4ng1bV3PKievLEw3UvXatxX2PrcXavz43sBflHmvYwxN/vmq081l/9t+S4xclt+aFqxeM/WXtlz5GUYF2Nx9kpVqjuoU8TPlRY7f42oQIGAvELCFD15EXM4QFQ75Zr1qmHHXXZMt5Z+KNF8ORxxx1VRGrLus6ih/nPIWcUlHW7muQJ0Kwv8XoOLHTqYlgxb6JuaBtPF0YP5uFR+jwJkANRzAIygEBQ7LYDKJDopHQCFWkeQoaiOYKiLsbAFiaUN/pNh9YZm/p8Lx0Z5cf5eC34iFVFwcc/ea2QbQiIqpiDz1vVIZkiMgRNTiwllJ/KW8BmBaEOsRMg6etvFhK5EAQHT9DKD9IvD0EUUa19N6bqHUij2kidvVT8gpyIRPP5I0SO4/15QjE7Rtj2JyRc6eoTu1nFJRTBMULkNYXhadCxTxbAsbfipZw4x+Sz2WQWeIsW4/u5kNyr6Dj1kD2sbvZksCnk1xjenNVOFt44/O2PZqCAaAP+/EzpqbjLJcudKJl7NTC2vc6z+t9AnlV0CKpbcNgvLoaAk0LLnjrC4ij2zYSAB77tV3EUNKokyIKvds6NlP447dqq2qix1wULQbU7Vwb/qsjaH/ZeIeD9blqqlq/7mqe/HfCo50PMQMSD95i1E9eo60CAAAA");

/* ================================================================
   Main router — asset serving, public site, admin SPA, API dispatch
   ================================================================ */

function htmlResp(html, status) {
  return new Response(html, {
    status: status || 200,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'strict-origin-when-cross-origin' },
  });
}

/* content-addressed ETag for text assets → repeat loads revalidate with 304 */
function etagFor(text) {
  /* cheap, stable, in-isolate hash (FNV-1a 32-bit) — the asset content
     is identical across isolates because it is baked at build time */
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = (h * 0x01000193) >>> 0;
  }
  return 'w"' + h.toString(16) + '-' + text.length.toString(16) + '"';
}
function textAssetResp(request, body, contentType) {
  const etag = etagFor(body);
  if (request.headers.get('If-None-Match') === etag) {
    return new Response(null, { status: 304, headers: { ETag: etag, 'Cache-Control': 'no-cache' } });
  }
  return new Response(body, {
    headers: {
      'Content-Type': contentType + '; charset=utf-8',
      'Cache-Control': 'no-cache',
      ETag: etag,
    },
  });
}

async function handleScheduled(event, env, ctx) {
  if (!env.DB) return;
  try {
    await initSchema(env);
    await purgeOldLogs(env);
    invalidatePublicStats();
  } catch { }
  /* automatic health-check sweep ("تست گیرنده"): every N hours the router
     re-tests every provider and every key so the smart router always has
     fresh status/latency to switch on. */
  try {
    const site = await getSiteSettings(env);
    const hours = clampInt(site.autoTestHours, 0, 168, 6);
    if (hours > 0) {
      const last = await getSetting(env, 'last_auto_test_at', '');
      const lastMs = last ? new Date(last).getTime() : 0;
      if (!lastMs || isNaN(lastMs) || nowMs() - lastMs > hours * 3600 * 1000) {
        await autoTestSweep(env);
      }
    }
  } catch { /* cron must never throw */ }
}

async function handleFetch(request, env, ctx) {
  const url = new URL(request.url);
  const path = url.pathname;

  try {
    /* ---------- static assets ---------- */
    if (path === '/_a/public.css') return textAssetResp(request, ASSETS.publicCss, 'text/css');
    if (path === '/_a/public.js') return textAssetResp(request, ASSETS.publicJs, 'application/javascript');
    if (path === '/_a/admin.css') return textAssetResp(request, ASSETS.css, 'text/css');
    if (path === '/_a/admin.js') return textAssetResp(request, ASSETS.js, 'application/javascript');
    if (path === '/_a/vazirmatn.woff2') return new Response(FONT_VAZIR, { headers: { 'Content-Type': 'font/woff2', 'Cache-Control': 'public, max-age=31536000, immutable' } });
    if (path === '/_a/jetbrains.woff2') return new Response(FONT_JBMONO, { headers: { 'Content-Type': 'font/woff2', 'Cache-Control': 'public, max-age=31536000, immutable' } });
    if (path === '/_a/favicon.svg') return new Response(ASSETS.favicon, { headers: { 'Content-Type': 'image/svg+xml', 'Cache-Control': 'public, max-age=86400' } });

    /* ---------- health ---------- */
    if (path === '/healthz' || path === '/health') {
      return jsonResp(200, { ok: true, app: APP_NAME, version: APP_VERSION, db: !!env.DB, ai: !!env.AI });
    }

    /* ---------- public API (LLM gateway) ---------- */
    if (path.startsWith('/v1/') || path === '/v1' ||
        path.startsWith('/v1beta/') || path === '/v1beta' ||
        path.startsWith('/openai/') || path.startsWith('/anthropic/') || path.startsWith('/gemini/') ||
        path === '/openai' || path === '/anthropic' || path === '/gemini') {
      return handlePublicApi(request, env, ctx, path);
    }

    /* ---------- REST API ---------- */
    if (path.startsWith('/api/')) {
      if (path.startsWith('/api/admin/')) {
        return handleAdminApi(request, env, ctx, path, url);
      }
      if (path.startsWith('/api/public/') || path.startsWith('/api/playground/')) {
        return handlePublicSiteApi(request, env, ctx, path);
      }
      return jsonResp(404, { ok: false, error: 'not_found' });
    }

    /* ---------- admin SPA (also reachable via `/#Admin` on the public site) ---------- */
    if (path === '/admin' || path.startsWith('/admin/')) {
      return htmlResp(ASSETS.html);
    }

    /* ---------- public site (hash-routed SPA: #/ #/leaderboard #/docs #/tools #/models) ---------- */
    if (path === '/' || path === '/index.html') {
      return htmlResp(ASSETS.publicHtml);
    }

    return htmlResp(notFoundPage(), 404);
  } catch (e) {
    return jsonResp(500, { error: { message: 'Internal gateway error: ' + String((e && e.message) || e), type: 'gateway_error' } });
  }
}

module.exports = {
  async fetch(request, env, ctx) {
    return handleFetch(request, env, ctx);
  },
  async scheduled(event, env, ctx) {
    return handleScheduled(event, env, ctx);
  },
};

function notFoundPage() {
  return `<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>404 — ${APP_NAME}</title></head>
<body style="font-family:Vazirmatn,sans-serif;background:#131210;color:#e7e1d2;display:grid;place-items:center;min-height:100vh">
<div style="border:2px solid #e7e1d2;box-shadow:8px 8px 0 rgba(231,225,210,.22);padding:40px 60px;text-align:center;background:#1a1916">
<div style="font-family:monospace;font-size:2.4rem;font-weight:800">404</div>
<div style="color:#8b8475;margin-top:8px">صفحه‌ای که دنبالش بودید اینجا نیست.</div>
<a href="/" style="display:inline-block;margin-top:18px;color:#6d5cff;font-weight:700;text-decoration:none;border:1.5px solid #6d5cff;padding:8px 18px">→ صفحه اصلی</a>
</div></body></html>`;
}
