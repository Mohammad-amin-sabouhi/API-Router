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

function isHttpsRequest(request) {
  if (!request) return false;
  try {
    if (new URL(request.url).protocol === 'https:') return true;
    return String(request.headers.get('X-Forwarded-Proto') || '').toLowerCase() === 'https';
  } catch { return false; }
}
async function issueSession(env, request) {
  const secret = await getSessionSecret(env);
  const site = await getSiteSettings(env);
  const exp = nowMs() + clampInt(site.sessionHours, 1, 24 * 30, 24) * 3600 * 1000;
  const sig = await hmacHex(secret, `admin.${exp}`);
  const token = `${exp}.${sig}`;
  const secure = isHttpsRequest(request) ? ' Secure;' : '';
  return {
    token,
    cookie: `${SESSION_COOKIE}=${token}; Path=/; HttpOnly;${secure} SameSite=Strict; Max-Age=${clampInt(site.sessionHours, 1, 24 * 30, 24) * 3600}`,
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
function clearSessionCookie(request) {
  const secure = isHttpsRequest(request) ? ' Secure;' : '';
  return `${SESSION_COOKIE}=; Path=/; HttpOnly;${secure} SameSite=Strict; Max-Age=0`;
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
