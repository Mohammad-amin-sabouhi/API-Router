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
