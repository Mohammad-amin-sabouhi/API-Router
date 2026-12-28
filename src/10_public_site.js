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
