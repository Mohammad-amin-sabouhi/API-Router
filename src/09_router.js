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

/* ================================================================
   Relay endpoint — lets a local/self-hosted router (or any client
   holding the shared token) forward upstream calls through this
   deployed Worker. Useful when the local network cannot reach the
   AI providers directly. Requires RELAY_TOKEN (env) or the
   `relay_token` setting; private/loopback targets are blocked.
   ================================================================ */
function relayError(status, error, message) {
  return jsonResp(status, { ok: false, error, message: message || error }, { 'X-Relay-Error': '1' });
}
async function handleRelay(request, env) {
  if (request.method === 'GET') {
    return jsonResp(200, { ok: true, relay: true, app: APP_NAME, version: APP_VERSION });
  }
  if (request.method !== 'POST') return relayError(405, 'method_not_allowed');
  let token = env.RELAY_TOKEN || '';
  if (!token) { try { token = await getSetting(env, 'relay_token', ''); } catch { /* no db */ } }
  if (!token) return relayError(503, 'relay_disabled', 'Set RELAY_TOKEN on this Worker (or save relay_token in settings) to enable the relay.');
  const provided = request.headers.get('X-Relay-Token') || '';
  if (!safeEqual(provided, String(token))) return relayError(401, 'relay_unauthorized');
  let payload;
  try { payload = await request.json(); } catch { return relayError(400, 'invalid_json'); }
  const target = String((payload && payload.url) || '');
  if (!/^https?:\/\//i.test(target)) return relayError(400, 'invalid_target');
  if (isPrivateUrl(target) && env.RELAY_ALLOW_PRIVATE !== '1') return relayError(403, 'target_blocked', 'Private/loopback targets are blocked by the relay.');
  const method = String((payload && payload.method) || 'POST').toUpperCase();
  if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'].includes(method)) return relayError(400, 'invalid_method');
  const headers = {};
  for (const [k, v] of Object.entries((payload && payload.headers) || {})) {
    if (!v) continue;
    const lk = k.toLowerCase();
    if (['host', 'content-length', 'connection', 'cf-connecting-ip', 'x-relay-token'].includes(lk)) continue;
    headers[k] = String(v);
  }
  let body;
  if (payload && payload.bodyB64) {
    try { body = bytesFromB64(String(payload.bodyB64)); } catch { return relayError(400, 'bad_body_b64'); }
  } else if (payload && payload.body !== undefined && payload.body !== null) {
    body = typeof payload.body === 'string' ? payload.body : JSON.stringify(payload.body);
  }
  const timeoutMs = clampInt(payload && payload.timeoutMs, 1000, 300000, 120000);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const init = { method, headers, signal: ctrl.signal };
    if (body !== undefined && method !== 'GET' && method !== 'HEAD') init.body = body;
    const res = await fetch(target, init);
    clearTimeout(timer);
    const outHeaders = new Headers();
    for (const h of ['content-type', 'cache-control', 'retry-after', 'x-request-id']) {
      const v = res.headers.get(h);
      if (v) outHeaders.set(h, v);
    }
    outHeaders.set('X-Relay-Upstream-Status', String(res.status));
    return new Response(res.body, { status: res.status, headers: outHeaders });
  } catch (e) {
    clearTimeout(timer);
    return relayError(502, 'relay_upstream_error', String((e && e.message) || e));
  }
}

async function handleFetch(request, env, ctx) {
  const url = new URL(request.url);
  const path = url.pathname;

  try {
    /* ---------- relay (Worker as egress proxy for local routers) ---------- */
    if (path === '/api/relay' || path === '/api/relay/health') return handleRelay(request, env);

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
      return jsonResp(200, {
        ok: true, app: APP_NAME, version: APP_VERSION, db: !!env.DB, ai: !!env.AI,
        runtime: env.__runtime || 'worker',
        tunnel: env.__tunnel ? 'managed' : undefined,
        relay: !!(env.RELAY_TOKEN || (env.__relayReady)),
      });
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
      /* Node self-host edition: no public landing page — go straight to the admin panel */
      if (env.__runtime === 'node') {
        return new Response(null, { status: 302, headers: { Location: '/admin', 'Cache-Control': 'no-store' } });
      }
      return htmlResp(ASSETS.publicHtml);
    }

    return htmlResp(notFoundPage(), 404);
  } catch (e) {
    return jsonResp(500, { error: { message: 'Internal gateway error: ' + String((e && e.message) || e), type: 'gateway_error' } });
  }
}

export default {
  async fetch(request, env, ctx) {
    return handleFetch(request, env, ctx);
  },
  async scheduled(event, env, ctx) {
    return handleScheduled(event, env, ctx);
  },
  /* Node self-host injects a proxy-aware fetch (HTTP/HTTPS/SOCKS5) here */
  setUpstreamFetch(fn) {
    MEM.upstreamFetch = typeof fn === 'function' ? fn : null;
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
