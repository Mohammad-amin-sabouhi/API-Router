/* ============ data layer (Cloudflare D1) ============ */

const SCHEMA_VERSION = 3;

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
    saved_tokens INTEGER NOT NULL DEFAULT 0,
    upstream_key TEXT NOT NULL DEFAULT '',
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
  `CREATE TABLE IF NOT EXISTS combos (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    models TEXT NOT NULL DEFAULT '[]',
    strategy TEXT NOT NULL DEFAULT 'fallback',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS key_usage (
    provider_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    requests INTEGER NOT NULL DEFAULT 0,
    tokens INTEGER NOT NULL DEFAULT 0,
    cost REAL NOT NULL DEFAULT 0,
    last_used_at TEXT,
    PRIMARY KEY (provider_id, key_id)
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
  }
  /* --- v3 migration: logs.saved_tokens + logs.upstream_key --- */
  if (curN < 3) {
    try { await db.prepare("SELECT saved_tokens FROM logs LIMIT 1").first(); }
    catch { try { await db.prepare("ALTER TABLE logs ADD COLUMN saved_tokens INTEGER NOT NULL DEFAULT 0").run(); } catch { /* column exists */ } }
    try { await db.prepare("SELECT upstream_key FROM logs LIMIT 1").first(); }
    catch { try { await db.prepare("ALTER TABLE logs ADD COLUMN upstream_key TEXT NOT NULL DEFAULT ''").run(); } catch { /* column exists */ } }
  }
  if (curN < SCHEMA_VERSION) await setSetting(env, 'schema_version', String(SCHEMA_VERSION));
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
    /* v3 — token saver, output style, hedging, relay */
    tokenSaver: 'balanced',    // off | light | balanced | aggressive
    outputStyle: 'off',        // off | concise | caveman | lazy
    hedgeMs: 0,                // 0 = off; e.g. 250 races the 2 best channels in parallel
    relayEnabled: false,       // route upstream calls through a deployed Worker relay
    relayUrl: '',              // e.g. https://my-router.workers.dev
    relayToken: '',            // shared secret (RELAY_TOKEN on the relay Worker)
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
  if (!TOKEN_SAVER_MODES.includes(merged.tokenSaver)) merged.tokenSaver = 'balanced';
  if (!Object.prototype.hasOwnProperty.call(OUTPUT_STYLES, merged.outputStyle)) merged.outputStyle = 'off';
  setRelayCache(merged);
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
  if (patch.tokenSaver !== undefined) next.tokenSaver = TOKEN_SAVER_MODES.includes(patch.tokenSaver) ? patch.tokenSaver : cur.tokenSaver;
  if (patch.outputStyle !== undefined) next.outputStyle = Object.prototype.hasOwnProperty.call(OUTPUT_STYLES, patch.outputStyle) ? patch.outputStyle : cur.outputStyle;
  if (patch.hedgeMs !== undefined) next.hedgeMs = clampInt(patch.hedgeMs, 0, 5000, cur.hedgeMs || 0);
  if (patch.relayUrl !== undefined) {
    const u = String(patch.relayUrl || '').trim().replace(/\/+$/, '');
    next.relayUrl = /^https?:\/\//i.test(u) ? u.slice(0, 300) : '';
  }
  if (patch.relayToken !== undefined) next.relayToken = String(patch.relayToken || '').slice(0, 300);
  if (patch.relayEnabled !== undefined) next.relayEnabled = !!patch.relayEnabled;
  await setSettingJson(env, 'site_settings', next);
  setRelayCache(next);
  return next;
}

/* ---------- providers ---------- */
function normalizeProviderKey(k) {
  return {
    id: k.id || uid(), label: k.label || '', value: k.value || '',
    accountId: String(k.accountId || '').trim(),
    rpmLimit: clampInt(k.rpmLimit, 0, 100000, 0),
    enabled: k.enabled !== false, status: k.status || 'unknown',
    failCount: k.failCount || 0, coolUntil: k.coolUntil || 0, lastLatency: k.lastLatency || null,
    usedRequests: clampInt(k.usedRequests, 0, 1e12, 0),
    usedTokens: clampInt(k.usedTokens, 0, 1e15, 0),
    usedUsd: clampFloat(k.usedUsd, 0, 1e9, 0),
    lastUsedAt: k.lastUsedAt || null,
  };
}
function providerFromRow(row) {
  return {
    id: row.id, name: row.name, preset: row.preset, type: row.type, baseUrl: row.base_url,
    models: jsonSafeParse(row.models, []), modelMapping: jsonSafeParse(row.model_mapping, {}),
    keys: (jsonSafeParse(row.keys, []) || []).map(normalizeProviderKey),
    weight: row.weight, priority: row.priority, enabled: !!row.enabled, notes: row.notes || '',
    status: row.status, latencyMs: row.latency_ms, testedAt: row.tested_at,
    createdAt: row.created_at, updatedAt: row.updated_at,
  };
}
function providerToRow(p) {
  return [
    p.id, p.name, p.preset || 'custom', p.type || 'openai', p.baseUrl,
    JSON.stringify(p.models || []), JSON.stringify(p.modelMapping || {}),
    JSON.stringify((p.keys || []).map(normalizeProviderKey)),
    clampInt(p.weight, 1, 100, 10), clampInt(p.priority, 0, 100, 0), p.enabled ? 1 : 0,
    String(p.notes || ''), p.status || 'unknown', p.latencyMs == null ? null : clampInt(p.latencyMs, 0, 10 * 60 * 1000, null),
    p.testedAt || null, p.createdAt || nowISO(), p.updatedAt || nowISO(),
  ];
}
const PROVIDER_COLS = 'id, name, preset, type, base_url, models, model_mapping, keys, weight, priority, enabled, notes, status, latency_ms, tested_at, created_at, updated_at';

/* merge per-account usage counters (key_usage table) into provider keys */
async function mergeKeyUsage(env, list) {
  try {
    const { results } = await env.DB.prepare('SELECT provider_id, key_id, requests, tokens, cost, last_used_at FROM key_usage').all();
    if (!results || !results.length) return list;
    const map = new Map();
    for (const r of results) map.set(r.provider_id + ':' + r.key_id, r);
    for (const p of list) {
      for (const k of p.keys || []) {
        const u = map.get(p.id + ':' + k.id);
        if (u) {
          k.usedRequests = u.requests || 0;
          k.usedTokens = u.tokens || 0;
          k.usedUsd = u.cost || 0;
          k.lastUsedAt = u.last_used_at || null;
        }
      }
    }
  } catch { /* key_usage table may not exist yet */ }
  return list;
}

async function listProviders(env) {
  const now = nowMs();
  if (MEM.providersCache.data && now - MEM.providersCache.at < 10000) return MEM.providersCache.data;
  const { results } = await env.DB.prepare(`SELECT ${PROVIDER_COLS} FROM providers ORDER BY priority DESC, created_at ASC`).all();
  const list = (results || []).map(providerFromRow);
  await mergeKeyUsage(env, list);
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
  try { await env.DB.prepare('DELETE FROM key_usage WHERE provider_id = ?').bind(id).run(); } catch { /* optional */ }
  invalidateProviders();
  invalidatePublicStats();
}

/* ---------- combos (multi-model fallback chains) ---------- */
function comboFromRow(row) {
  return {
    id: row.id, name: row.name, models: jsonSafeParse(row.models, []),
    strategy: row.strategy || 'fallback', enabled: !!row.enabled,
    createdAt: row.created_at, updatedAt: row.updated_at,
  };
}
async function listCombos(env) {
  const now = nowMs();
  if (MEM.combosCache.data && now - MEM.combosCache.at < 10000) return MEM.combosCache.data;
  let list = [];
  try {
    const { results } = await env.DB.prepare('SELECT id, name, models, strategy, enabled, created_at, updated_at FROM combos ORDER BY created_at ASC').all();
    list = (results || []).map(comboFromRow);
  } catch { list = []; }
  MEM.combosCache = { at: now, data: list };
  return list;
}
function invalidateCombos() { MEM.combosCache = { at: 0, data: null }; }
async function getCombo(env, id) {
  const row = await env.DB.prepare('SELECT id, name, models, strategy, enabled, created_at, updated_at FROM combos WHERE id = ?').bind(id).first();
  return row ? comboFromRow(row) : null;
}
async function upsertCombo(env, c) {
  await env.DB.prepare(`INSERT INTO combos (id, name, models, strategy, enabled, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET name=excluded.name, models=excluded.models, strategy=excluded.strategy,
      enabled=excluded.enabled, updated_at=excluded.updated_at`).bind(
    c.id, c.name, JSON.stringify(c.models || []), c.strategy || 'fallback', c.enabled ? 1 : 0,
    c.createdAt || nowISO(), c.updatedAt || nowISO()
  ).run();
  invalidateCombos();
}
async function deleteCombo(env, id) {
  await env.DB.prepare('DELETE FROM combos WHERE id = ?').bind(id).run();
  invalidateCombos();
}
function findCombo(combos, model) {
  const raw = String(model || '').trim();
  if (!raw) return null;
  let name = null;
  if (/^combo[:/]/i.test(raw)) name = raw.replace(/^combo[:/]/i, '').trim();
  const lower = raw.toLowerCase();
  for (const c of combos || []) {
    if (!c.enabled) continue;
    if (name && c.name.toLowerCase() === name.toLowerCase()) return c;
    if (!name && c.name.toLowerCase() === lower) return c;
  }
  return null;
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
  await env.DB.prepare(`INSERT INTO logs (ts, key_id, key_name, provider_id, provider_name, model, channel_type, input_tokens, output_tokens, cost, latency_ms, status_code, ok, stream, error, smart_route, saved_tokens, upstream_key, ip, ua)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).bind(
    entry.ts || nowISO(), entry.keyId || '', entry.keyName || '', entry.providerId || '', entry.providerName || '',
    entry.model || '', entry.channelType || '', fmtTokens(entry.inputTokens), fmtTokens(entry.outputTokens),
    fmtCost(entry.cost), clampInt(entry.latencyMs, 0, 10 * 60 * 1000, 0), clampInt(entry.statusCode, 0, 599, 0),
    entry.ok ? 1 : 0, entry.stream ? 1 : 0, String(entry.error || '').slice(0, 500),
    String(entry.smartRoute || '').slice(0, 300), clampInt(entry.savedTokens, 0, 1e12, 0),
    String(entry.upstreamKey || '').slice(0, 120), entry.ip || '', String(entry.ua || '').slice(0, 250)
  ).run();
}
async function bumpUpstreamKeyUsage(env, providerId, keyId, tokens, cost) {
  if (!providerId || !keyId) return;
  try {
    await env.DB.prepare(`INSERT INTO key_usage (provider_id, key_id, requests, tokens, cost, last_used_at)
      VALUES (?, ?, 1, ?, ?, ?)
      ON CONFLICT(provider_id, key_id) DO UPDATE SET
        requests = requests + 1, tokens = tokens + excluded.tokens, cost = cost + excluded.cost,
        last_used_at = excluded.last_used_at`).bind(
      providerId, keyId, fmtTokens(tokens), fmtCost(cost || 0), nowISO()
    ).run();
  } catch { /* best effort */ }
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
  { re: /api\.cloudflare\.com\/client\/v4/i, preset: 'cfapi', type: 'cfapi', name: 'Cloudflare Workers AI (REST)' },
  { re: /models\.github\.ai/i, preset: 'github', type: 'openai', name: 'GitHub Models' },
  { re: /api\.studio\.nebius\.ai/i, preset: 'nebius', type: 'openai', name: 'Nebius AI Studio' },
  { re: /api\.scaleway\.ai/i, preset: 'scaleway', type: 'openai', name: 'Scaleway AI' },
  { re: /api\.lambdalabs\.com/i, preset: 'lambda', type: 'openai', name: 'Lambda Labs' },
  { re: /api\.featherless\.ai/i, preset: 'featherless', type: 'openai', name: 'Featherless AI' },
  { re: /api\.kluster\.ai/i, preset: 'kluster', type: 'openai', name: 'Kluster AI' },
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
