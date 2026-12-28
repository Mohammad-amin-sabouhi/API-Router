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
    if (engine !== 'openai' && engine !== 'cfapi') { lastError = `this endpoint requires an OpenAI-compatible provider`; lastStatus = 400; continue; }
    const base = engine === 'cfapi' ? cfApiBase(attempt.provider, attempt.key) : attempt.provider.baseUrl;
    const url = upstreamUrl('openai', base, kind);
    const headers = upstreamHeaders('openai', attempt.key.value);
    headers['Content-Type'] = request.headers.get('Content-Type') || 'application/octet-stream';
    const t0 = nowMs();
    let res;
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), clampInt(site.upstreamTimeoutMs, 5000, 600000, 120000));
      res = await upFetch(url, { method: 'POST', headers, body: buf, signal: ctrl.signal });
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
