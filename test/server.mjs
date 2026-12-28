/* Local dev server — runs the API panel worker with a mock D1 + mock upstreams */
import http from 'node:http';
import { MockD1 } from './mock_d1.mjs';
import { installMockUpstream } from './mock_upstream.mjs';

const worker = (await import('../dist/worker.js')).default;
const PORT = 8787;

/* seed some demo data so the UI has content */
const ENV = { DB: new MockD1() };
installMockUpstream();

let pending = [];
const ctx = () => ({ waitUntil: (p) => { pending.push(Promise.resolve(p).catch(() => {})); } });

async function seed() {
  const call = async (method, path, opts = {}) => {
    const h = { ...(opts.headers || {}) };
    if (opts.body !== undefined) h['Content-Type'] = 'application/json';
    const req = new Request('http://localhost:' + PORT + path, { method, headers: h, body: opts.body === undefined ? undefined : JSON.stringify(opts.body) });
    return worker.fetch(req, ENV, ctx());
  };
  let r = await call('POST', '/api/admin/setup', { body: { password: 'demo12345' } });
  const A = { 'X-API-Panel-Admin': '1', Cookie: r.headers.get('Set-Cookie').split(';')[0] };
  await call('POST', '/api/admin/providers', { headers: A, body: {
    name: 'OpenAI', preset: 'openai', type: 'openai', baseUrl: 'https://api.mockgpt.test',
    keys: 'sk-upstream-key-one\nsk-upstream-key-two', models: 'gpt-4o\ngpt-4o-mini\ntext-embedding-3-small',
  }});
  await call('POST', '/api/admin/providers', { headers: A, body: {
    name: 'Anthropic', preset: 'anthropic', type: 'anthropic', baseUrl: 'https://api.mockclaude.test',
    keys: 'sk-ant-upstream-key', models: 'claude-sonnet-4-5\nclaude-haiku-4-5',
  }});
  await call('POST', '/api/admin/providers', { headers: A, body: {
    name: 'Google Gemini', preset: 'gemini', type: 'gemini', baseUrl: 'https://api.mockgemini.test',
    keys: 'AIza-mock-google-key', models: 'gemini-2.5-flash\ngemini-2.0-flash', priority: 5,
  }});
  await call('POST', '/api/admin/keys', { headers: A, body: { name: 'Mobile App', quotaUsd: 10, rpmLimit: 60 } });
  await call('POST', '/api/admin/keys', { headers: A, body: { name: 'Demo Key', quotaUsd: 0, allowedModels: ['gpt-4o', 'claude-*'] } });
  /* generate some traffic for the dashboard */
  const rj = await (await call('POST', '/api/admin/keys', { headers: A, body: { name: 'Test' } })).json();
  const key = rj.key.key;
  for (const [i, [model, content]] of [['gpt-4o', 'hello world one'], ['claude-sonnet-4-5', 'hello claude'], ['gemini-2.5-flash', 'hello gemini'], ['gpt-4o', 'another test'], ['gpt-4o', 'third test']].entries()) {
    await call('POST', '/v1/chat/completions', { headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' }, body: { model, messages: [{ role: 'user', content }] } });
  }
  console.log('seeded.');
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost:' + PORT);
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = chunks.length ? Buffer.concat(chunks) : undefined;
    const headers = {};
    for (const [k, v] of Object.entries(req.headers)) headers[k] = Array.isArray(v) ? v.join(', ') : v;
    delete headers['host'];
    delete headers['connection'];
    headers['cf-connecting-ip'] = headers['x-forwarded-for'] || '127.0.0.1';
    const request = new Request(url.href, {
      method: req.method,
      headers,
      body: ['GET', 'HEAD'].includes(req.method) ? undefined : body,
    });
    const out = await worker.fetch(request, ENV, ctx());
    const h = {};
    out.headers.forEach((v, k) => {
      if (k.toLowerCase() === 'set-cookie') return;
      h[k] = v;
    });
    /* multiple set-cookie support */
    const sc = [];
    try {
      if (out.headers.has('set-cookie')) {
        const getSetCookie = out.headers.getSetCookie ? out.headers.getSetCookie() : [out.headers.get('set-cookie')];
        sc.push(...getSetCookie);
      }
    } catch {}
    if (sc.length) h['set-cookie'] = sc;
    res.writeHead(out.status, h);
    if (!out.body) { res.end(); return; }
    const reader = out.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      res.write(Buffer.from(value));
    }
    res.end();
  } catch (e) {
    console.error('server error', e);
    res.writeHead(500); res.end('err');
  }
});

server.listen(PORT, async () => {
  console.log('API panel dev server → http://localhost:' + PORT + '/admin  (password: demo12345)');
  await seed();
});
