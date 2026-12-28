/* ================================================================
   v3 features — token saver, output styles, relay/proxy fetch,
   Cloudflare multi-account helpers
   ================================================================ */

/* ---------- token saver (RTK-style tool-output compression) ----------
   Compresses tool results (OpenAI tool messages, Anthropic tool_result
   blocks, Gemini functionResponse, Responses function_call_output)
   before the request leaves the router. Safe by design: if the result
   is not smaller, the original text is kept untouched. */
const TOKEN_SAVER_MODES = ['off', 'light', 'balanced', 'aggressive'];
const TOKEN_SAVER_LIMITS = {
  light: { maxLines: 500, maxChars: 20000 },
  balanced: { maxLines: 220, maxChars: 9000 },
  aggressive: { maxLines: 90, maxChars: 4000 },
};

const OUTPUT_STYLES = {
  off: '',
  concise: 'Be concise and direct. Skip filler, repetition and unnecessary explanations. Preserve every technical detail, code block, command and number.',
  caveman: 'Reply in terse caveman-style fragments: short, technical, no filler. Keep all code, commands, numbers and technical accuracy intact. Example: "Bug in loop. Fix: add index."',
  lazy: 'Act as a lazy senior developer: pick the smallest working change, prefer deletion over addition, stdlib over new dependencies, one-liners over abstractions. Never skip input validation, error handling, security, or anything explicitly requested.',
};

function compressToolOutput(text, mode) {
  if (typeof text !== 'string' || text.length < 160) return text;
  const limits = TOKEN_SAVER_LIMITS[mode] || TOKEN_SAVER_LIMITS.balanced;
  let out = text;
  /* strip ANSI escape sequences (colored test/build output) */
  out = out.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '').replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '');
  out = out.replace(/\r\n?/g, '\n');
  /* pretty-printed JSON → compact JSON when meaningfully smaller */
  const trimmed = out.trim();
  if ((trimmed.startsWith('{') || trimmed.startsWith('[')) && trimmed.length > 400) {
    try {
      const compact = JSON.stringify(JSON.parse(trimmed));
      if (compact && compact.length < out.length * 0.85) out = compact;
    } catch { /* not JSON */ }
  }
  const rawLines = out.split('\n');
  const lines = [];
  let prev = null, run = 0;
  const flushRun = () => { if (run > 1) lines.push(`  … (same line repeated ${run - 1} more times)`); run = 0; };
  for (let line of rawLines) {
    line = line.replace(/[ \t]+$/g, '');
    if (line === prev) { run++; continue; }
    if (run > 0) flushRun();
    if (line === '' && lines.length && lines[lines.length - 1] === '') continue;
    lines.push(line);
    prev = line; run = 1;
  }
  if (run > 1) flushRun();
  out = lines.join('\n');
  if (lines.length > limits.maxLines) {
    const head = Math.ceil(limits.maxLines * 0.6);
    const tail = limits.maxLines - head;
    const omitted = lines.length - limits.maxLines;
    const omittedChars = lines.slice(head, lines.length - tail).reduce((a, l) => a + l.length + 1, 0);
    out = lines.slice(0, head).join('\n') + `\n… [token saver: ${omitted} lines / ${omittedChars} chars omitted] …\n` + lines.slice(-tail).join('\n');
  }
  if (out.length > limits.maxChars) {
    const head = Math.floor(limits.maxChars * 0.6), tail = Math.floor(limits.maxChars * 0.35);
    const omitted = out.length - head - tail;
    out = out.slice(0, head) + `\n… [token saver: ${omitted} chars omitted] …\n` + out.slice(-tail);
  }
  if (out.length >= text.length * 0.97) return text;
  return out;
}

function applyTokenSaver(body, ingest, mode) {
  if (!body || typeof body !== 'object' || !mode || mode === 'off') return { body, savedChars: 0, savedTokens: 0, changed: false };
  let saved = 0, changed = false;
  const shrink = (s) => {
    if (typeof s !== 'string') return s;
    const c = compressToolOutput(s, mode);
    if (c !== s) { saved += s.length - c.length; changed = true; }
    return c;
  };
  const clone = { ...body };
  if (ingest === 'openai') {
    if (Array.isArray(body.messages)) {
      let touched = false;
      const msgs = body.messages.map(m => {
        if (!m || typeof m !== 'object') return m;
        if (m.role === 'tool' || m.role === 'function') {
          if (typeof m.content === 'string') {
            const c = shrink(m.content);
            if (c !== m.content) { touched = true; return { ...m, content: c }; }
          } else if (Array.isArray(m.content)) {
            let partTouched = false;
            const parts = m.content.map(p => {
              if (p && p.type === 'text' && typeof p.text === 'string') {
                const c = shrink(p.text);
                if (c !== p.text) { partTouched = true; return { ...p, text: c }; }
              }
              return p;
            });
            if (partTouched) { touched = true; return { ...m, content: parts }; }
          }
        }
        return m;
      });
      if (touched) clone.messages = msgs;
    }
    /* OpenAI Responses API: input[].type === 'function_call_output' */
    if (Array.isArray(body.input)) {
      let touched = false;
      const input = body.input.map(it => {
        if (it && it.type === 'function_call_output' && typeof it.output === 'string') {
          const c = shrink(it.output);
          if (c !== it.output) { touched = true; return { ...it, output: c }; }
        }
        return it;
      });
      if (touched) clone.input = input;
    }
  } else if (ingest === 'anthropic') {
    if (Array.isArray(body.messages)) {
      let touched = false;
      const msgs = body.messages.map(m => {
        if (!m || !Array.isArray(m.content)) return m;
        let mt = false;
        const content = m.content.map(b => {
          if (!b || b.type !== 'tool_result') return b;
          if (typeof b.content === 'string') {
            const c = shrink(b.content);
            if (c !== b.content) { mt = true; return { ...b, content: c }; }
          } else if (Array.isArray(b.content)) {
            let bt = false;
            const blocks = b.content.map(x => {
              if (x && x.type === 'text' && typeof x.text === 'string') {
                const c = shrink(x.text);
                if (c !== x.text) { bt = true; return { ...x, text: c }; }
              }
              return x;
            });
            if (bt) { mt = true; return { ...b, content: blocks }; }
          }
          return b;
        });
        if (mt) { touched = true; return { ...m, content }; }
        return m;
      });
      if (touched) clone.messages = msgs;
    }
  } else if (ingest === 'gemini') {
    if (Array.isArray(body.contents)) {
      let touched = false;
      const contents = body.contents.map(c => {
        if (!c || !Array.isArray(c.parts)) return c;
        let ct = false;
        const parts = c.parts.map(p => {
          if (!p || !p.functionResponse) return p;
          const fr = p.functionResponse;
          if (typeof fr.response === 'string') {
            const x = shrink(fr.response);
            if (x !== fr.response) { ct = true; return { ...p, functionResponse: { ...fr, response: x } }; }
          } else if (fr.response && typeof fr.response === 'object') {
            let rt = false;
            const resp = { ...fr.response };
            for (const k of Object.keys(resp)) {
              if (typeof resp[k] === 'string') {
                const x = shrink(resp[k]);
                if (x !== resp[k]) { resp[k] = x; rt = true; }
              }
            }
            if (rt) { ct = true; return { ...p, functionResponse: { ...fr, response: resp } }; }
          }
          return p;
        });
        if (ct) { touched = true; return { ...c, parts }; }
        return c;
      });
      if (touched) clone.contents = contents;
    }
  }
  return { body: changed ? clone : body, savedChars: saved, savedTokens: Math.ceil(saved / 4), changed };
}

/* ---------- output style prompt injection (concise / caveman / lazy) ---------- */
function applyOutputStyle(body, ingest, style) {
  const prompt = OUTPUT_STYLES[style];
  if (!prompt || !body || typeof body !== 'object') return body;
  const clone = { ...body };
  const appendText = (content) => {
    if (typeof content === 'string') return content ? content + '\n\n' + prompt : prompt;
    if (Array.isArray(content)) return [...content, { type: 'text', text: prompt }];
    return prompt;
  };
  if (ingest === 'openai') {
    if (Array.isArray(body.messages)) {
      const msgs = [...body.messages];
      const idx = msgs.findIndex(m => m && (m.role === 'system' || m.role === 'developer'));
      if (idx >= 0) msgs[idx] = { ...msgs[idx], content: appendText(msgs[idx].content) };
      else msgs.unshift({ role: 'system', content: prompt });
      clone.messages = msgs;
    } else if (body.instructions !== undefined || body.input !== undefined) {
      clone.instructions = body.instructions ? String(body.instructions) + '\n\n' + prompt : prompt;
    }
  } else if (ingest === 'anthropic') {
    if (Array.isArray(body.system)) clone.system = [...body.system, { type: 'text', text: prompt }];
    else clone.system = body.system ? String(body.system) + '\n\n' + prompt : prompt;
  } else if (ingest === 'gemini') {
    const si = body.systemInstruction;
    if (si && Array.isArray(si.parts)) clone.systemInstruction = { ...si, parts: [...si.parts, { text: prompt }] };
    else if (typeof si === 'string') clone.systemInstruction = { parts: [{ text: si + '\n\n' + prompt }] };
    else clone.systemInstruction = { parts: [{ text: prompt }] };
  }
  return clone;
}

/* ---------- relay client + upstream fetch hook ----------
   The Node server injects a proxy-aware fetch (HTTP/HTTPS/SOCKS5) via
   setUpstreamFetch(). The relay setting routes every upstream call
   through a deployed API Router Worker (`/api/relay`) so providers stay
   reachable even when the local network cannot reach them directly. */
function setRelayCache(site) {
  const url = String((site && site.relayUrl) || '').trim().replace(/\/+$/, '');
  MEM.relay = (site && site.relayEnabled && /^https?:\/\//i.test(url)) ? { url, token: String(site.relayToken || '') } : null;
}
function parseRetryAfter(v) {
  if (!v) return 0;
  const s = String(v).trim();
  if (/^\d+$/.test(s)) return Math.min(3600000, parseInt(s, 10) * 1000);
  const t = new Date(s).getTime();
  if (!isNaN(t)) return Math.max(0, Math.min(3600000, t - nowMs()));
  return 0;
}
async function relayFetch(relay, url, init) {
  const method = (init && init.method) || 'GET';
  const headers = {};
  if (init && init.headers) {
    if (typeof init.headers.forEach === 'function' && !Array.isArray(init.headers)) init.headers.forEach((v, k) => { headers[k] = v; });
    else for (const [k, v] of Object.entries(init.headers)) headers[k] = v;
  }
  let body, bodyB64;
  if (init && init.body != null) {
    if (typeof init.body === 'string') body = init.body;
    else if (init.body instanceof Uint8Array) bodyB64 = b64FromBytes(init.body);
    else if (init.body instanceof ArrayBuffer) bodyB64 = b64FromBytes(new Uint8Array(init.body));
    else body = String(init.body);
  }
  const payload = { url: String(url), method, headers, body, bodyB64, timeoutMs: 180000 };
  const doFetch = MEM.upstreamFetch || fetch;
  return doFetch(relay.url + '/api/relay', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Relay-Token': relay.token || '' },
    body: JSON.stringify(payload),
    signal: init && init.signal,
  });
}
async function upFetch(url, init) {
  const relay = MEM.relay;
  if (relay && !String(url).startsWith(relay.url + '/api/relay')) {
    return relayFetch(relay, url, init);
  }
  const fn = MEM.upstreamFetch || fetch;
  return fn(url, init);
}

/* ---------- Cloudflare Workers AI REST (multi-account) helpers ---------- */
function cfApiBase(provider, key) {
  const acc = String((key && key.accountId) || '').trim();
  const base = String((provider && provider.baseUrl) || '').trim();
  if (base && base.includes('{account_id}')) return normalizeBase(base.replace(/\{account_id\}/g, acc));
  if (base && /\/accounts\/[A-Za-z0-9_-]+\/ai\/v1$/i.test(normalizeBase(base))) return normalizeBase(base);
  return `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(acc)}/ai/v1`;
}
function cfModelsUrl(provider, key) {
  const acc = String((key && key.accountId) || '').trim();
  const base = String((provider && provider.baseUrl) || '').trim();
  if (base && base.includes('{account_id}')) {
    const b = normalizeBase(base.replace(/\{account_id\}/g, acc)).replace(/\/ai\/v1$/i, '');
    return b + '/ai/models/search?per_page=200';
  }
  return `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(acc)}/ai/models/search?per_page=200`;
}
function cfModelsFromJson(j) {
  const out = [];
  if (!j) return out;
  const arr = Array.isArray(j.result) ? j.result : (Array.isArray(j.data) ? j.data : (Array.isArray(j.models) ? j.models : []));
  for (const m of arr) {
    const name = typeof m === 'string' ? m : (m && (m.name || m.id));
    if (name && String(name).startsWith('@cf/')) out.push(String(name));
  }
  return [...new Set(out)];
}
function isPrivateUrl(u) {
  try {
    const parsed = new URL(u);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return true;
    const h = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (!h) return true;
    if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return true;
    if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h) || /^169\.254\./.test(h) || /^0\./.test(h)) return true;
    if (/^172\.(1[6-9]|2\d|3[01])\./.test(h)) return true;
    if (h === '::1' || h.startsWith('fc') || h.startsWith('fd') || h.startsWith('fe80')) return true;
    return false;
  } catch { return true; }
}
