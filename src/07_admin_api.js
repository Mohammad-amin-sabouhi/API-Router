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

/* Merge imported providers (from local agents / local model servers) into the DB:
   match by normalized Base URL (or name), add missing keys and models. */
async function applyImportedProviders(env, list) {
  const providers = await listProviders(env);
  const added = [], updated = [], skipped = [];
  for (const p of list || []) {
    if (!p || !p.baseUrl) { skipped.push((p && p.name) || 'invalid'); continue; }
    const norm = normalizeBase(p.baseUrl);
    let existing = providers.find(x => normalizeBase(x.baseUrl) === norm);
    if (!existing) existing = providers.find(x => x.name === p.name);
    if (existing) {
      const keys = [...(existing.keys || [])];
      let changed = false;
      for (const k of p.keys || []) {
        if (!k || !k.value) continue;
        if (keys.some(x => x.value === k.value)) continue;
        keys.push({ id: uid(), label: k.label || p.name || '', value: k.value, enabled: true, status: 'unknown' });
        changed = true;
      }
      const models = [...new Set([...(existing.models || []), ...(p.models || [])])];
      if (models.length !== (existing.models || []).length) changed = true;
      if (changed) {
        await upsertProvider(env, { ...existing, keys, models, updatedAt: nowISO() });
        updated.push(existing.name);
      } else skipped.push(existing.name + ' (already connected)');
    } else {
      const keys = (p.keys || []).filter(k => k && k.value).map(k => ({ id: uid(), label: k.label || '', value: k.value, enabled: true, status: 'unknown' }));
      if (!keys.length && !/^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])/i.test(p.baseUrl)) { skipped.push((p.name || 'provider') + ' (no key)'); continue; }
      const prov = {
        id: uid(), name: String(p.name || 'Imported').slice(0, 60), preset: p.preset || 'custom', type: p.type || 'openai',
        baseUrl: norm, models: [...new Set(p.models || [])].slice(0, 400), modelMapping: {},
        keys, weight: 10, priority: 0, enabled: true, notes: String(p.notes || '').slice(0, 300),
        status: 'unknown', latencyMs: null, testedAt: null, createdAt: nowISO(), updatedAt: nowISO(),
      };
      await upsertProvider(env, prov);
      added.push(prov.name);
    }
  }
  return { added, updated, skipped };
}

/* ---- provider payload validation ---- */
function parseKeyInput(raw, type) {
  const lines = String(raw || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  const out = [];
  for (const line of lines) {
    if (type === 'cfapi') {
      let accountId = '', value = '', label = '';
      if (line.includes('|')) {
        const parts = line.split('|').map(s => s.trim());
        accountId = parts[0] || ''; value = parts[1] || ''; label = parts.slice(2).join('|') || '';
      } else if (line.includes('=')) {
        const i = line.indexOf('=');
        accountId = line.slice(0, i).trim(); value = line.slice(i + 1).trim();
      } else if (line.includes(':')) {
        const i = line.indexOf(':');
        accountId = line.slice(0, i).trim(); value = line.slice(i + 1).trim();
      } else {
        value = line;
      }
      if (value) out.push({ accountId, value, label });
    } else {
      out.push({ value: line });
    }
  }
  return out;
}
function providerFromBody(b, existing) {
  const preset = String(b.preset || (existing && existing.preset) || 'custom');
  let type = String(b.type || (existing && existing.type) || 'openai');
  if (!['openai', 'anthropic', 'gemini', 'workers', 'cfapi'].includes(type)) type = 'openai';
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
  let baseUrl = normalizeBase(String(b.baseUrl || (existing && existing.baseUrl) || ''));
  if (type === 'cfapi' && (!baseUrl || !/^https?:\/\//i.test(baseUrl))) baseUrl = 'https://api.cloudflare.com/client/v4';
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
  if (typeof keys === 'string') keys = parseKeyInput(keys, type);
  if (keys && !Array.isArray(keys)) keys = [];
  let keyObjs;
  if (keys && keys.length && typeof keys[0] === 'string') {
    keyObjs = keys.filter(Boolean).map(v => normalizeProviderKey({ value: String(v), enabled: true }));
  } else {
    keyObjs = (keys || (existing && existing.keys) || []).map(k => normalizeProviderKey({
      ...k, value: String(k.value || '').trim(),
    })).filter(k => k.value);
  }
  if (!keyObjs.length) return { err: 'no_keys' };
  if (type === 'cfapi' && keyObjs.some(k => !k.accountId)) return { err: 'account_id_required' };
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
  if (p.type === 'cfapi') {
    url = cfModelsUrl(p, key);
    headers = { 'Authorization': 'Bearer ' + key.value };
  } else if (p.type === 'gemini') {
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
    res = await upFetch(url, { headers, signal: ctrl.signal });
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
    if (p.type === 'cfapi') {
      models = cfModelsFromJson(j).slice(0, 500);
    } else {
      let arr = null;
      if (Array.isArray(j)) arr = j;
      else if (j && Array.isArray(j.data)) arr = j.data;
      else if (j && Array.isArray(j.models)) arr = j.models;
      else if (j && Array.isArray(j.result)) arr = j.result;
      if (arr) models = arr.map(x => typeof x === 'string' ? x : (x.id || x.name || '')).filter(Boolean).map(s => String(s).replace(/^models\//, '')).slice(0, 500);
    }
  } catch { }
  if (p.type === 'cfapi' && res.ok && !models.length) {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 15000);
      const r2 = await upFetch(cfApiBase(p, key) + '/models', { headers, signal: ctrl.signal });
      clearTimeout(timer);
      if (r2.ok) {
        const j2 = await r2.json().catch(() => null);
        models = cfModelsFromJson(j2).slice(0, 500);
      }
    } catch { /* keep empty */ }
  }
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
    const s = await issueSession(env, request);
    return jsonResp(200, { ok: true }, { 'Set-Cookie': s.cookie });
  }

  if (path === '/api/admin/login' && method === 'POST') {
    const ip = clientIp(request);
    if (loginThrottled(ip)) return jsonResp(429, { ok: false, error: 'rate_limited', message: 'Too many attempts. Try again in a few minutes.' });
    const b = await readBodyJson(request);
    const okPass = await verifyAdminPassword(env, String(b.password || ''));
    if (!okPass) { recordLoginFail(ip); return jsonResp(401, { ok: false, error: 'wrong_password' }); }
    recordLoginOk(ip);
    const s = await issueSession(env, request);
    return jsonResp(200, { ok: true }, { 'Set-Cookie': s.cookie });
  }

  /* ---------- everything below requires a session ---------- */
  const guard = await requireAdmin(request, env);
  if (!guard.ok) return guard.resp;

  if (path === '/api/admin/logout' && method === 'POST') {
    return jsonResp(200, { ok: true }, { 'Set-Cookie': clearSessionCookie(request) });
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
    let type = String(b.type || 'openai');
    if (!['openai', 'anthropic', 'gemini', 'cfapi'].includes(type)) type = 'openai';
    let baseUrl = String(b.baseUrl || '').trim().replace(/\/+$/, '');
    if (type === 'cfapi' && !baseUrl) baseUrl = 'https://api.cloudflare.com/client/v4';
    if (!/^https?:\/\//i.test(baseUrl)) return jsonResp(400, { ok: false, error: 'base_url_invalid' });
    const key = String(b.key || '').trim();
    if (!key) return jsonResp(400, { ok: false, error: 'no_keys' });
    const accountId = String(b.accountId || '').trim();
    if (type === 'cfapi' && !accountId) return jsonResp(400, { ok: false, error: 'account_id_required' });
    const fake = { type, baseUrl, keys: [{ id: 'tmp', value: key, accountId, enabled: true }] };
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

  /* ---------- combos (multi-model fallback chains) ---------- */
  if (path === '/api/admin/combos' && method === 'GET') {
    const combos = await listCombos(env);
    return jsonResp(200, { ok: true, combos });
  }
  if (path === '/api/admin/combos' && method === 'POST') {
    const b = await readBodyJson(request);
    const name = String(b.name || '').trim();
    if (!name) return jsonResp(400, { ok: false, error: 'name_required' });
    let models = b.models;
    if (typeof models === 'string') models = models.split(/[\n,]/).map(s => s.trim()).filter(Boolean);
    if (!Array.isArray(models)) models = [];
    models = [...new Set(models.map(m => String(m).trim()).filter(Boolean))].slice(0, 50);
    if (!models.length) return jsonResp(400, { ok: false, error: 'models_required' });
    const strategy = ['fallback', 'round-robin', 'fastest'].includes(b.strategy) ? b.strategy : 'fallback';
    const c = { id: uid(), name: name.slice(0, 60), models, strategy, enabled: b.enabled !== undefined ? !!b.enabled : true, createdAt: nowISO(), updatedAt: nowISO() };
    await upsertCombo(env, c);
    return jsonResp(200, { ok: true, combo: c });
  }
  m = /^\/api\/admin\/combos\/([A-Za-z0-9_-]+)$/.exec(path);
  if (m) {
    const existing = await getCombo(env, m[1]);
    if (!existing) return jsonResp(404, { ok: false, error: 'not_found' });
    if (method === 'GET') return jsonResp(200, { ok: true, combo: existing });
    if (method === 'PUT') {
      const b = await readBodyJson(request);
      let models = b.models !== undefined ? b.models : existing.models;
      if (typeof models === 'string') models = models.split(/[\n,]/).map(s => s.trim()).filter(Boolean);
      if (!Array.isArray(models)) models = existing.models;
      models = [...new Set(models.map(m => String(m).trim()).filter(Boolean))].slice(0, 50);
      if (!models.length) return jsonResp(400, { ok: false, error: 'models_required' });
      const c = {
        ...existing,
        name: b.name !== undefined ? (String(b.name).trim().slice(0, 60) || existing.name) : existing.name,
        models,
        strategy: ['fallback', 'round-robin', 'fastest'].includes(b.strategy) ? b.strategy : existing.strategy,
        enabled: b.enabled !== undefined ? !!b.enabled : existing.enabled,
        updatedAt: nowISO(),
      };
      await upsertCombo(env, c);
      return jsonResp(200, { ok: true, combo: c });
    }
    if (method === 'DELETE') { await deleteCombo(env, m[1]); return jsonResp(200, { ok: true }); }
  }

  /* ---------- Cloudflare multi-account (Workers AI REST API) ---------- */
  if (path === '/api/admin/cf-accounts' && method === 'GET') {
    const providers = await listProviders(env);
    const cf = providers.filter(p => p.type === 'cfapi').map(p => ({
      id: p.id, name: p.name, enabled: p.enabled, status: p.status, latencyMs: p.latencyMs,
      models: p.models || [],
      accounts: (p.keys || []).map(k => ({
        providerId: p.id, providerName: p.name, keyId: k.id, label: k.label || '', accountId: k.accountId || '',
        tokenMasked: k.value ? (k.value.slice(0, 4) + '••••' + k.value.slice(-4)) : '',
        enabled: k.enabled !== false, status: k.status, lastLatency: k.lastLatency,
        rpmLimit: k.rpmLimit || 0, usedRequests: k.usedRequests || 0, usedTokens: k.usedTokens || 0,
        usedUsd: k.usedUsd || 0, lastUsedAt: k.lastUsedAt || null,
      })),
    }));
    return jsonResp(200, { ok: true, binding: !!env.AI, providers: cf, models: WORKERS_AI_MODELS });
  }
  if (path === '/api/admin/cf-accounts' && method === 'POST') {
    const b = await readBodyJson(request);
    const action = String(b.action || '');
    const providers = await listProviders(env);
    if (action === 'add') {
      let accountId = String(b.accountId || '').trim();
      const token = String(b.token || '').trim();
      if (!token) return jsonResp(400, { ok: false, error: 'token_required' });
      if (!accountId) {
        /* auto-discover the account id from the token */
        try {
          const ctrl = new AbortController();
          const timer = setTimeout(() => ctrl.abort(), 15000);
          const r = await upFetch('https://api.cloudflare.com/client/v4/accounts', { headers: { Authorization: 'Bearer ' + token }, signal: ctrl.signal });
          clearTimeout(timer);
          const j = await r.json().catch(() => null);
          const first = j && Array.isArray(j.result) && j.result[0];
          if (first && first.id) accountId = String(first.id);
        } catch { /* handled below */ }
      }
      if (!accountId) return jsonResp(400, { ok: false, error: 'account_id_required' });
      let target = providers.find(p => p.type === 'cfapi' && (b.providerId ? p.id === b.providerId : true));
      if (!target) {
        target = {
          id: uid(), name: String(b.name || 'Cloudflare Workers AI (چند اکانت)').slice(0, 60), preset: 'cfapi', type: 'cfapi',
          baseUrl: 'https://api.cloudflare.com/client/v4',
          models: Array.isArray(b.models) && b.models.length ? b.models.map(String) : [...WORKERS_AI_MODELS],
          modelMapping: {}, keys: [], weight: 10, priority: 0, enabled: true,
          notes: 'چند اکانت Cloudflare Workers AI از طریق REST API — هر اکانت یک کلید با Account ID و API Token.',
          status: 'unknown', latencyMs: null, testedAt: null, createdAt: nowISO(), updatedAt: nowISO(),
        };
      }
      if ((target.keys || []).some(k => k.value === token)) return jsonResp(400, { ok: false, error: 'duplicate_account' });
      target.keys = [...(target.keys || []), normalizeProviderKey({ label: String(b.label || '').slice(0, 40), value: token, accountId, enabled: true })];
      if (Array.isArray(b.models) && b.models.length) target.models = [...new Set([...(target.models || []), ...b.models.map(String)])].slice(0, 400);
      await upsertProvider(env, { ...target, updatedAt: nowISO() });
      return jsonResp(200, { ok: true, provider: target });
    }
    if (action === 'remove') {
      const p = providers.find(x => x.id === b.providerId && x.type === 'cfapi');
      if (!p) return jsonResp(404, { ok: false, error: 'not_found' });
      const keys = (p.keys || []).filter(k => k.id !== b.keyId);
      if (!keys.length) { await deleteProvider(env, p.id); return jsonResp(200, { ok: true, deleted: true }); }
      await upsertProvider(env, { ...p, keys, updatedAt: nowISO() });
      return jsonResp(200, { ok: true });
    }
    if (action === 'toggle') {
      const p = providers.find(x => x.id === b.providerId && x.type === 'cfapi');
      if (!p) return jsonResp(404, { ok: false, error: 'not_found' });
      const keys = (p.keys || []).map(k => k.id === b.keyId ? { ...k, enabled: b.enabled !== undefined ? !!b.enabled : !k.enabled } : k);
      await upsertProvider(env, { ...p, keys, updatedAt: nowISO() });
      return jsonResp(200, { ok: true });
    }
    if (action === 'test') {
      const p = providers.find(x => x.id === b.providerId && x.type === 'cfapi');
      if (!p) return jsonResp(404, { ok: false, error: 'not_found' });
      const key = (p.keys || []).find(k => k.id === b.keyId);
      if (!key) return jsonResp(404, { ok: false, error: 'key_not_found' });
      const r = await testProviderChannel(env, { ...p, keys: [key] });
      const keys = (p.keys || []).map(k => k.id === key.id ? {
        ...k, status: r.status === 'valid' ? 'valid' : (r.status === 'warn' ? 'warn' : 'invalid'),
        lastLatency: r.latency || k.lastLatency, failCount: r.status === 'valid' ? 0 : (k.failCount || 0),
      } : k);
      await upsertProvider(env, { ...p, keys, status: r.status, latencyMs: r.latency || p.latencyMs, testedAt: nowISO(), updatedAt: nowISO() });
      return jsonResp(200, { ok: true, result: { status: r.status, latency: r.latency, error: r.error, url: r.url, httpStatus: r.httpStatus, modelCount: (r.models || []).length } });
    }
    if (action === 'fetch-models') {
      const p = providers.find(x => x.id === b.providerId && x.type === 'cfapi');
      if (!p) return jsonResp(404, { ok: false, error: 'not_found' });
      let models = [];
      for (const k of (p.keys || []).filter(x => x.enabled !== false && x.value)) {
        const r = await testProviderChannel(env, { ...p, keys: [k] });
        if (r.models && r.models.length) { models = r.models; break; }
      }
      if (!models.length) return jsonResp(400, { ok: false, error: 'no_models' });
      await upsertProvider(env, { ...p, models: [...new Set(models)].slice(0, 400), updatedAt: nowISO() });
      return jsonResp(200, { ok: true, models, count: models.length });
    }
    return jsonResp(400, { ok: false, error: 'bad_action' });
  }

  /* ---------- tunnel (Node self-host: cloudflared) ---------- */
  if (path === '/api/admin/tunnel' && method === 'GET') {
    if (env.__tunnel && typeof env.__tunnel.status === 'function') {
      return jsonResp(200, { ok: true, available: true, ...(await env.__tunnel.status()) });
    }
    return jsonResp(200, { ok: true, available: false, runtime: 'worker', reason: 'Cloudflare Workers are already public; the tunnel runs in the Node self-host edition.' });
  }
  if (path === '/api/admin/tunnel' && method === 'POST') {
    if (!env.__tunnel) return jsonResp(400, { ok: false, error: 'tunnel_unavailable' });
    const b = await readBodyJson(request);
    const action = String(b.action || '');
    try {
      if (action === 'start') return jsonResp(200, { ok: true, ...(await env.__tunnel.start(b.config || {})) });
      if (action === 'stop') return jsonResp(200, { ok: true, ...(await env.__tunnel.stop()) });
      if (action === 'restart') return jsonResp(200, { ok: true, ...(await env.__tunnel.restart(b.config || {})) });
      if (action === 'config') return jsonResp(200, { ok: true, ...(await env.__tunnel.configure(b.config || {})) });
      if (action === 'install') return jsonResp(200, { ok: true, ...(await env.__tunnel.install()) });
      return jsonResp(400, { ok: false, error: 'bad_action' });
    } catch (e) {
      return jsonResp(500, { ok: false, error: String((e && e.message) || e) });
    }
  }

  /* ---------- relay connectivity test ---------- */
  if (path === '/api/admin/relay/test' && method === 'POST') {
    const b = await readBodyJson(request);
    const site = await getSiteSettings(env);
    const url = String(b.url !== undefined ? b.url : site.relayUrl || '').trim().replace(/\/+$/, '');
    const token = String(b.token !== undefined ? b.token : site.relayToken || '');
    const target = String(b.target || 'https://api.cloudflare.com/client/v4');
    if (!/^https?:\/\//i.test(url)) return jsonResp(400, { ok: false, error: 'relay_url_invalid' });
    if (!/^https?:\/\//i.test(target)) return jsonResp(400, { ok: false, error: 'target_invalid' });
    const t0 = nowMs();
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 20000);
      const directFetch = MEM.upstreamFetch || fetch;
      const res = await directFetch(url + '/api/relay', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Relay-Token': token },
        body: JSON.stringify({ url: target, method: 'GET', headers: {}, timeoutMs: 15000 }),
        signal: ctrl.signal,
      });
      clearTimeout(timer);
      const text = await res.text().catch(() => '');
      return jsonResp(200, { ok: res.status < 500, status: res.status, latency: nowMs() - t0, sample: text.slice(0, 200) });
    } catch (e) {
      return jsonResp(200, { ok: false, error: String((e && e.message) || e), latency: nowMs() - t0 });
    }
  }

  /* ---------- self-update (Node self-host: GitHub check + apply + restart) ---------- */
  if (path === '/api/admin/update' && method === 'GET') {
    if (env.__updater && typeof env.__updater.status === 'function') {
      return jsonResp(200, { ok: true, supported: true, ...env.__updater.status() });
    }
    return jsonResp(200, {
      ok: true, supported: false, available: false, runtime: env.__runtime || 'worker',
      current: { version: APP_VERSION, commit: '' }, note: 'worker_managed',
    });
  }
  if (path === '/api/admin/update' && method === 'POST') {
    if (!env.__updater) return jsonResp(400, { ok: false, error: 'update_unavailable' });
    const b = await readBodyJson(request);
    const action = String(b.action || '');
    try {
      if (action === 'check') return jsonResp(200, { ok: true, supported: true, ...(await env.__updater.check()) });
      if (action === 'apply') {
        const res = await env.__updater.apply();
        let restarted = false;
        if (res.updated && env.__updater.canRestart && env.__updater.canRestart()) {
          restarted = !!env.__updater.restart();
        }
        return jsonResp(200, { ok: true, supported: true, ...env.__updater.status(), updated: !!res.updated, restarted });
      }
      if (action === 'config') return jsonResp(200, { ok: true, supported: true, ...env.__updater.configure({ autoUpdate: !!b.autoUpdate }) });
      if (action === 'restart') {
        const restarted = !!env.__updater.restart();
        return jsonResp(200, { ok: true, restarted, ...env.__updater.status() });
      }
      return jsonResp(400, { ok: false, error: 'bad_action' });
    } catch (e) {
      return jsonResp(500, { ok: false, error: String((e && e.message) || e) });
    }
  }

  /* ---------- local agents & local models (Node self-host) ---------- */
  if (path === '/api/admin/agents' && method === 'GET') {
    if (!env.__agents) return jsonResp(200, { ok: true, supported: false, runtime: env.__runtime || 'worker', note: 'node_only' });
    try {
      const data = await env.__agents.scan({ refresh: url.searchParams.get('refresh') === '1' });
      return jsonResp(200, { ok: true, ...data });
    } catch (e) { return jsonResp(500, { ok: false, error: String((e && e.message) || e) }); }
  }
  if (path === '/api/admin/agents/import' && method === 'POST') {
    if (!env.__agents) return jsonResp(400, { ok: false, error: 'agents_unavailable' });
    const b = await readBodyJson(request);
    const agentId = String(b.agent || '').toLowerCase();
    try {
      const plan = await env.__agents.importAgent(agentId);
      const res = await applyImportedProviders(env, plan.providers || []);
      return jsonResp(200, {
        ok: true, agent: agentId, added: res.added, updated: res.updated,
        skipped: [...(plan.skipped || []), ...res.skipped], notes: plan.notes || [],
        providers: await listProviders(env),
      });
    } catch (e) { return jsonResp(500, { ok: false, error: String((e && e.message) || e) }); }
  }
  if (path === '/api/admin/local/add' && method === 'POST') {
    if (!env.__agents) return jsonResp(400, { ok: false, error: 'agents_unavailable' });
    const b = await readBodyJson(request);
    try {
      const plan = await env.__agents.localProvider(String(b.serverId || ''), { models: b.models });
      if (!plan) return jsonResp(404, { ok: false, error: 'local_server_not_found' });
      const res = await applyImportedProviders(env, [plan]);
      return jsonResp(200, { ok: true, added: res.added, updated: res.updated, skipped: res.skipped, providers: await listProviders(env) });
    } catch (e) { return jsonResp(500, { ok: false, error: String((e && e.message) || e) }); }
  }

  /* ---------- runtime / system info ---------- */
  if (path === '/api/admin/system' && method === 'GET') {
    const site = await getSiteSettings(env);
    let tunnel = null;
    if (env.__tunnel && typeof env.__tunnel.status === 'function') { try { tunnel = await env.__tunnel.status(); } catch { } }
    let update = null;
    if (env.__updater && typeof env.__updater.status === 'function') { try { update = env.__updater.status(); } catch { } }
    return jsonResp(200, {
      ok: true, app: APP_NAME, version: APP_VERSION,
      runtime: env.__runtime || 'worker',
      node: env.__nodeVersion || null, platform: env.__platform || null, arch: env.__arch || null,
      uptimeSec: env.__startedAt ? Math.round((nowMs() - env.__startedAt) / 1000) : null,
      memoryMb: typeof env.__memoryMb === 'function' ? env.__memoryMb() : null,
      proxy: env.__proxy || null,
      relay: { enabled: !!site.relayEnabled, url: site.relayUrl || '' },
      tunnel,
      update,
      cloudflared: env.__tunnel && typeof env.__tunnel.binaryInfo === 'function' ? await env.__tunnel.binaryInfo() : null,
    });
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
    const totals = await env.DB.prepare(`SELECT COUNT(*) AS requests, COALESCE(SUM(input_tokens),0) AS tin, COALESCE(SUM(output_tokens),0) AS tout, COALESCE(SUM(cost),0) AS cost, COALESCE(AVG(latency_ms),0) AS avg_lat, COALESCE(SUM(saved_tokens),0) AS saved FROM logs WHERE ts >= ?`).bind(sinceTs).first();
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
    const recent = await env.DB.prepare('SELECT id, ts, key_name, provider_name, model, input_tokens, output_tokens, cost, latency_ms, status_code, ok, stream, error, smart_route, saved_tokens, upstream_key FROM logs ORDER BY id DESC LIMIT 12').all();
    const activeKeys = keys.filter(k => k.enabled).length;
    const healthyChannels = providers.filter(p => p.enabled && p.status !== 'invalid').length;
    /* per upstream account usage (multi-account balancing) */
    let keyUsage = [];
    try {
      const ku = await env.DB.prepare('SELECT provider_id, key_id, requests, tokens, cost, last_used_at FROM key_usage ORDER BY requests DESC LIMIT 100').all();
      const provMap2 = new Map(providers.map(p => [p.id, p]));
      keyUsage = (ku.results || []).map(r => {
        const p = provMap2.get(r.provider_id);
        const k = p && (p.keys || []).find(x => x.id === r.key_id);
        return {
          providerId: r.provider_id, providerName: p ? p.name : '—',
          keyId: r.key_id, label: k ? (k.label || k.accountId || k.id) : r.key_id,
          requests: r.requests || 0, tokens: r.tokens || 0, cost: r.cost || 0, lastUsedAt: r.last_used_at || null,
        };
      });
    } catch { /* optional */ }
    return jsonResp(200, {
      ok: true,
      totals: {
        requests: totals ? totals.requests : 0,
        tokens: (totals ? totals.tin + totals.tout : 0),
        cost: totals ? totals.cost : 0,
        avgLatency: totals ? Math.round(totals.avg_lat) : 0,
        errors: errRow ? errRow.n : 0,
        tokensSaved: totals ? (totals.saved || 0) : 0,
      },
      keyUsage,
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
    const combos = await listCombos(env);
    return jsonResp(200, {
      ok: true, app: APP_NAME, version: APP_VERSION, exportedAt: nowISO(),
      settings: site, pricingOverrides: overrides, providers, keys, combos,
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
    let nCombos = 0;
    for (const c of b.combos || []) {
      if (!c || !c.name || !Array.isArray(c.models) || !c.models.length) continue;
      await upsertCombo(env, {
        id: c.id || uid(), name: String(c.name).slice(0, 60), models: c.models.map(String).slice(0, 50),
        strategy: ['fallback', 'round-robin', 'fastest'].includes(c.strategy) ? c.strategy : 'fallback',
        enabled: c.enabled !== false, createdAt: c.createdAt || nowISO(), updatedAt: nowISO(),
      });
      nCombos++;
    }
    invalidateProviders();
    return jsonResp(200, { ok: true, providers: nProv, keys: nKeys, combos: nCombos });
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
      try { await env.DB.prepare('DELETE FROM key_usage').run(); } catch { /* optional */ }
      invalidateKeys();
      invalidateProviders();
      invalidatePublicStats();
      return jsonResp(200, { ok: true });
    }
    if (b.scope === 'everything') {
      await env.DB.prepare('DELETE FROM logs').run();
      await env.DB.prepare('DELETE FROM usage_daily').run();
      await env.DB.prepare('DELETE FROM apikeys').run();
      await env.DB.prepare('DELETE FROM providers').run();
      try { await env.DB.prepare('DELETE FROM combos').run(); } catch { /* optional */ }
      try { await env.DB.prepare('DELETE FROM key_usage').run(); } catch { /* optional */ }
      await env.DB.prepare("DELETE FROM settings WHERE k != 'schema_version'").run();
      invalidateProviders();
      invalidateKeys();
      invalidateCombos();
      invalidatePublicStats();
      invalidateSettings();
      return jsonResp(200, { ok: true });
    }
    return jsonResp(400, { ok: false, error: 'scope_required' });
  }

  return jsonResp(404, { ok: false, error: 'not_found' });
}
