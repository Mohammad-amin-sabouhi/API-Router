/* API Router v3 feature tests — multi-account Cloudflare, combos, prefix
   routing, token saver, output styles, hedging, relay, per-key RPM. */
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { MockD1 } from './mock_d1.mjs';
import { installMockUpstream, CAPTURED } from './mock_upstream.mjs';

const BASE = 'https://gw.test';
let PASS = 0, FAIL = 0;
const FAILURES = [];
function ok(cond, name) {
  if (cond) { PASS++; }
  else { FAIL++; FAILURES.push(name); console.error('  ✗ FAIL:', name); }
}
function eq(a, b, name) { ok(JSON.stringify(a) === JSON.stringify(b), `${name} — got: ${JSON.stringify(a)} want: ${JSON.stringify(b)}`); }

const here = fileURLToPath(new URL('.', import.meta.url));
const workerPath = fs.existsSync(here + '../dist/worker.js') ? '../dist/worker.js' : '../cloudflare/worker.js';
const worker = (await import(workerPath)).default;

let pending = [];
const ctx = () => ({ waitUntil: (p) => { pending.push(Promise.resolve(p).catch(() => {})); } });
async function flush() { const p = pending; pending = []; await Promise.all(p); await new Promise(r => setTimeout(r, 30)); }

function makeReq(method, path, { body, headers, base } = {}) {
  const h = { ...(headers || {}) };
  if (body !== undefined) h['Content-Type'] = h['Content-Type'] || 'application/json';
  return new Request((base || BASE) + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
}
async function call(method, path, opts) { return worker.fetch(makeReq(method, path, opts), ENV, ctx()); }
async function callJson(method, path, opts) {
  const res = await call(method, path, opts);
  let j = null;
  try { j = await res.json(); } catch {}
  return { res, j };
}
const getCookie = (res) => res.headers.get('Set-Cookie') || '';

const ENV = { DB: new MockD1() };

async function main() {
  const restore = installMockUpstream();

  console.log('== V3-A. setup ==');
  let r = await call('POST', '/api/admin/setup', { body: { password: 'v3password' } });
  ok(r.status === 200, 'setup ok');
  const COOKIE = getCookie(r).split(';')[0];
  const H = { 'X-API-Panel-Admin': '1', Cookie: COOKIE };

  /* cookie Secure flag only on https */
  r = await call('POST', '/api/admin/login', { body: { password: 'v3password' }, base: 'http://gw.test' });
  ok(r.status === 200 && !/Secure/i.test(getCookie(r)), 'http login cookie is not Secure (LAN/local works)');
  r = await call('POST', '/api/admin/login', { body: { password: 'v3password' } });
  ok(/Secure/i.test(getCookie(r)), 'https login cookie is Secure');

  r = await callJson('POST', '/api/admin/providers', { headers: H, body: {
    name: 'MockOpenAI', preset: 'openai', type: 'openai', baseUrl: 'https://api.mockgpt.test',
    keys: 'sk-upstream-aaa\nsk-upstream-bbb', models: 'gpt-4o\ngpt-4o-mini\ntext-embedding-3-small',
  }});
  ok(r.j && r.j.ok, 'openai provider created');
  const PROV_OPENAI = r.j.provider.id;
  r = await callJson('POST', '/api/admin/providers', { headers: H, body: {
    name: 'MockClaude', preset: 'anthropic', type: 'anthropic', baseUrl: 'https://api.mockclaude.test',
    keys: 'sk-ant-upstream-1', models: 'claude-sonnet-4-5',
  }});
  const PROV_ANTH = r.j.provider.id;
  r = await callJson('POST', '/api/admin/providers', { headers: H, body: {
    name: 'MockGemini', preset: 'gemini', type: 'gemini', baseUrl: 'https://api.mockgemini.test',
    keys: 'AIza-mock-key', models: 'gemini-2.5-flash',
  }});
  ok(r.j && r.j.ok, 'anthropic + gemini providers created');
  r = await callJson('POST', '/api/admin/keys', { headers: H, body: { name: 'v3-key' } });
  const KEY = r.j.key.key;
  const auth = (k) => ({ Authorization: 'Bearer ' + (k || KEY), 'Content-Type': 'application/json' });

  console.log('== V3-B. Cloudflare multi-account (cfapi) ==');
  r = await callJson('POST', '/api/admin/providers', { headers: H, body: {
    name: 'CF Multi', preset: 'cfapi', type: 'cfapi', baseUrl: 'https://api.cloudflare.com/client/v4',
    keys: '0123456789abcdef0123456789abcdef|cf-token-aaa|Account A\nfedcba9876543210fedcba9876543210|cf-token-bbb|Account B',
    models: '@cf/meta/llama-3.3-70b-instruct-fp8-fast',
  }});
  ok(r.j && r.j.ok, 'cfapi provider created');
  const CF_ID = r.j.provider.id;
  eq(r.j.provider.keys.length, 2, 'two Cloudflare accounts parsed');
  eq(r.j.provider.keys[0].accountId, '0123456789abcdef0123456789abcdef', 'accountId parsed from accountId|token|label');
  eq(r.j.provider.keys[0].label, 'Account A', 'account label parsed');
  eq(r.j.provider.keys[1].accountId, 'fedcba9876543210fedcba9876543210', 'second accountId parsed');

  /* validation: cfapi without accountId is rejected */
  r = await callJson('POST', '/api/admin/providers', { headers: H, body: {
    name: 'CF Bad', preset: 'cfapi', type: 'cfapi', baseUrl: 'https://api.cloudflare.com/client/v4',
    keys: 'just-a-token', models: '@cf/meta/llama-3.3-70b-instruct-fp8-fast',
  }});
  eq(r.res.status, 400, 'cfapi without accountId rejected');
  eq(r.j.error, 'account_id_required', 'cfapi error code');

  /* per-account test */
  r = await callJson('POST', `/api/admin/providers/${CF_ID}/test-keys`, { headers: H, body: {} });
  ok(r.j.ok && r.j.keyResults.length === 2, 'cfapi test-keys ran on both accounts');
  ok(r.j.keyResults.every(k => k.status === 'valid'), 'cfapi both accounts valid');
  ok(r.j.keyResults[0].url.includes('/accounts/0123456789abcdef0123456789abcdef/ai/models/search'), 'cfapi test URL uses account id: ' + r.j.keyResults[0].url);

  /* chat across accounts: both accounts should be used */
  CAPTURED.length = 0;
  const cfModel = '@cf/meta/llama-3.3-70b-instruct-fp8-fast';
  for (let i = 0; i < 4; i++) {
    r = await callJson('POST', '/v1/chat/completions', { headers: auth(), body: { model: cfModel, messages: [{ role: 'user', content: 'cf-hello-' + i }] } });
    eq(r.res.status, 200, 'cfapi chat ' + i + ' → 200');
    ok(r.j.choices && /^CF\[[a-f0-9]{32}\]:PONG:cf-hello-/.test(r.j.choices[0].message.content), 'cfapi response converted: ' + (r.j.choices && r.j.choices[0].message.content));
  }
  const cfUrls = CAPTURED.filter(c => c.url.includes('api.cloudflare.com')).map(c => c.url);
  ok(cfUrls.length === 4, 'four cfapi upstream calls captured');
  ok(cfUrls.some(u => u.includes('/accounts/0123456789abcdef0123456789abcdef/ai/v1/chat/completions')), 'account A URL used');
  ok(cfUrls.some(u => u.includes('/accounts/fedcba9876543210fedcba9876543210/ai/v1/chat/completions')), 'account B URL used (multi-account rotation)');
  const cfAuths = CAPTURED.filter(c => c.url.includes('api.cloudflare.com')).map(c => c.headers['authorization']);
  ok(cfAuths.includes('Bearer cf-token-aaa') && cfAuths.includes('Bearer cf-token-bbb'), 'both account tokens used');

  /* cfapi streaming */
  r = await call('POST', '/v1/chat/completions', { headers: auth(), body: { model: cfModel, stream: true, messages: [{ role: 'user', content: 'cf-stream' }] } });
  eq(r.status, 200, 'cfapi stream 200');
  ok((r.headers.get('Content-Type') || '').includes('event-stream'), 'cfapi stream content-type');
  {
    const t = await r.text();
    const content = [...t.matchAll(/"content":"([^"]*)"/g)].map(m => m[1]).join('');
    ok(t.includes('[DONE]') && content.startsWith('STREAM-PONG:cf-stream'), 'cfapi stream body: ' + content);
  }

  /* cf-accounts admin API */
  r = await callJson('GET', '/api/admin/cf-accounts', { headers: H });
  ok(r.j.ok && r.j.providers.length === 1 && r.j.providers[0].accounts.length === 2, 'cf-accounts lists both accounts');
  ok(r.j.providers[0].accounts.every(a => a.usedRequests >= 1), 'cf-accounts shows per-account usage');
  r = await callJson('POST', '/api/admin/cf-accounts', { headers: H, body: { action: 'add', accountId: '11112222333344445555666677778888', token: 'cf-token-ccc', label: 'Account C' } });
  ok(r.j.ok && r.j.provider.keys.length === 3, 'cf-accounts add account');
  const CF_KEY_C = r.j.provider.keys.find(k => k.accountId === '11112222333344445555666677778888').id;
  r = await callJson('POST', '/api/admin/cf-accounts', { headers: H, body: { action: 'test', providerId: CF_ID, keyId: CF_KEY_C } });
  ok(r.j.ok && r.j.result.status === 'valid', 'cf-accounts test single account');
  r = await callJson('POST', '/api/admin/cf-accounts', { headers: H, body: { action: 'toggle', providerId: CF_ID, keyId: CF_KEY_C, enabled: false } });
  ok(r.j.ok, 'cf-accounts toggle account');
  r = await callJson('GET', '/api/admin/providers/' + CF_ID, { headers: H });
  ok(r.j.provider.keys.find(k => k.id === CF_KEY_C).enabled === false, 'account disabled persisted');
  r = await callJson('POST', '/api/admin/cf-accounts', { headers: H, body: { action: 'fetch-models', providerId: CF_ID } });
  ok(r.j.ok && r.j.models.includes('@cf/baai/bge-m3'), 'cf-accounts fetch-models');
  r = await callJson('POST', '/api/admin/cf-accounts', { headers: H, body: { action: 'remove', providerId: CF_ID, keyId: CF_KEY_C } });
  ok(r.j.ok, 'cf-accounts remove account');
  r = await callJson('GET', '/api/admin/providers/' + CF_ID, { headers: H });
  eq(r.j.provider.keys.length, 2, 'account removed');
  /* cfapi embeddings */
  r = await callJson('POST', '/v1/embeddings', { headers: auth(), body: { model: '@cf/baai/bge-m3', input: 'hello cf embed' } });
  eq(r.res.status, 200, 'cfapi embeddings 200');
  ok(r.j.data && r.j.data[0].embedding.length === 3, 'cfapi embeddings shape');
  /* invalid cfapi token flagged */
  r = await callJson('POST', '/api/admin/providers', { headers: H, body: {
    name: 'CF Bad Token', preset: 'cfapi', type: 'cfapi', baseUrl: 'https://api.cloudflare.com/client/v4',
    keys: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|bad-token|x', models: cfModel,
  }});
  const CF_BAD = r.j.provider.id;
  r = await callJson('POST', `/api/admin/providers/${CF_BAD}/test-keys`, { headers: H, body: {} });
  ok(r.j.keyResults.every(k => k.status === 'invalid'), 'cfapi bad token marked invalid');
  await call('DELETE', '/api/admin/providers/' + CF_BAD, { headers: H });

  console.log('== V3-C. combos (fallback chains) ==');
  r = await callJson('POST', '/api/admin/combos', { headers: H, body: { name: 'smart-stack', models: ['no-such-model', 'claude-sonnet-4-5'], strategy: 'fallback' } });
  ok(r.j.ok && r.j.combo.id, 'combo created');
  const COMBO_ID = r.j.combo.id;
  r = await callJson('POST', '/v1/chat/completions', { headers: auth(), body: { model: 'combo:smart-stack', messages: [{ role: 'user', content: 'combo-fallback' }] } });
  eq(r.res.status, 200, 'combo fallback chat 200');
  ok(r.j.choices[0].message.content.startsWith('PONG-ANTHROPIC:combo-fallback'), 'combo fell back to second model');
  r = await callJson('GET', '/v1/models', { headers: auth() });
  ok(r.j.data.some(m => m.id === 'combo:smart-stack'), 'combo listed in /v1/models');
  /* round-robin combo */
  r = await callJson('POST', '/api/admin/combos', { headers: H, body: { name: 'rr-stack', models: ['gpt-4o', 'claude-sonnet-4-5'], strategy: 'round-robin' } });
  const RR_ID = r.j.combo.id;
  CAPTURED.length = 0;
  for (let i = 0; i < 2; i++) {
    r = await callJson('POST', '/v1/chat/completions', { headers: auth(), body: { model: 'combo:rr-stack', messages: [{ role: 'user', content: 'rr-' + i }] } });
    eq(r.res.status, 200, 'round-robin combo call ' + i + ' → 200');
  }
  ok(CAPTURED.some(c => c.url.includes('api.mockgpt.test')) && CAPTURED.some(c => c.url.includes('api.mockclaude.test')), 'round-robin combo used both providers');
  /* update + delete */
  r = await callJson('PUT', '/api/admin/combos/' + RR_ID, { headers: H, body: { name: 'rr-stack-2', models: ['gpt-4o'], strategy: 'fastest', enabled: false } });
  ok(r.j.ok && r.j.combo.name === 'rr-stack-2' && r.j.combo.enabled === false, 'combo updated');
  r = await callJson('GET', '/api/admin/combos', { headers: H });
  ok(r.j.combos.length === 2, 'combos listed');
  r = await callJson('DELETE', '/api/admin/combos/' + RR_ID, { headers: H });
  ok(r.j.ok, 'combo deleted');
  /* export includes combos */
  r = await callJson('GET', '/api/admin/export', { headers: H });
  ok(Array.isArray(r.j.combos) && r.j.combos.some(c => c.name === 'smart-stack'), 'export includes combos');
  const snapshot = JSON.parse(JSON.stringify(r.j));

  console.log('== V3-D. provider prefix routing ==');
  CAPTURED.length = 0;
  r = await callJson('POST', '/v1/chat/completions', { headers: auth(), body: { model: 'openai/gpt-4o', messages: [{ role: 'user', content: 'prefix-openai' }] } });
  eq(r.res.status, 200, 'openai/gpt-4o routed');
  ok(CAPTURED[CAPTURED.length - 1].url.includes('api.mockgpt.test') && CAPTURED[CAPTURED.length - 1].body.model === 'gpt-4o', 'prefix selected provider + stripped model');
  CAPTURED.length = 0;
  r = await callJson('POST', '/v1/chat/completions', { headers: auth(), body: { model: 'anthropic/claude-sonnet-4-5', messages: [{ role: 'user', content: 'prefix-anth' }] } });
  eq(r.res.status, 200, 'anthropic/claude-sonnet-4-5 routed');
  ok(CAPTURED[CAPTURED.length - 1].url.includes('api.mockclaude.test'), 'anthropic prefix selected anthropic provider');
  CAPTURED.length = 0;
  r = await callJson('POST', '/v1/chat/completions', { headers: auth(), body: { model: 'cfapi/' + cfModel, messages: [{ role: 'user', content: 'prefix-cf' }] } });
  eq(r.res.status, 200, 'cfapi/@cf/... routed');
  ok(CAPTURED[CAPTURED.length - 1].url.includes('api.cloudflare.com'), 'cfapi prefix selected Cloudflare provider');
  r = await callJson('POST', '/v1/chat/completions', { headers: auth(), body: { model: 'nosuchprefix/gpt-4o', messages: [{ role: 'user', content: 'x' }] } });
  eq(r.res.status, 404, 'unknown prefix → 404');

  console.log('== V3-E. token saver ==');
  const bigTool = Array.from({ length: 400 }, (_, i) => `\x1b[32mline ${i % 40}\x1b[0m  repeated build output ${'x'.repeat(40)}`).join('\n');
  const toolBody = {
    model: 'gpt-4o',
    messages: [
      { role: 'user', content: 'run the build' },
      { role: 'assistant', content: null, tool_calls: [{ id: 'call_1', type: 'function', function: { name: 'run', arguments: '{}' } }] },
      { role: 'tool', tool_call_id: 'call_1', content: bigTool },
    ],
  };
  CAPTURED.length = 0;
  r = await call('POST', '/v1/chat/completions', { headers: auth(), body: toolBody });
  eq(r.status, 200, 'token saver chat 200');
  const savedHdr = parseInt(r.headers.get('X-API-Panel-Tokens-Saved') || '0', 10);
  ok(savedHdr > 0, 'X-API-Panel-Tokens-Saved header > 0: ' + savedHdr);
  {
    const up = CAPTURED[CAPTURED.length - 1];
    const toolMsg = up.body.messages.find(m => m.role === 'tool');
    ok(toolMsg.content.length < bigTool.length * 0.5, 'tool output compressed: ' + toolMsg.content.length + ' vs ' + bigTool.length);
    ok(!/\x1b\[/.test(toolMsg.content), 'ANSI escapes stripped');
    ok(/token saver|same line repeated/.test(toolMsg.content), 'compression marker present');
  }
  await flush();
  r = await callJson('GET', '/api/admin/logs?perPage=5', { headers: H });
  ok(r.j.logs[0].saved_tokens > 0, 'log row records saved_tokens');
  ok(r.j.logs[0].upstream_key, 'log row records upstream_key: ' + r.j.logs[0].upstream_key);
  /* bypass header */
  CAPTURED.length = 0;
  r = await call('POST', '/v1/chat/completions', { headers: { ...auth(), 'X-API-Panel-Token-Saver': 'off' }, body: toolBody });
  eq(r.status, 200, 'token saver off chat 200');
  eq(r.headers.get('X-API-Panel-Tokens-Saved'), null, 'no saved header when bypassed');
  {
    const up = CAPTURED[CAPTURED.length - 1];
    const toolMsg = up.body.messages.find(m => m.role === 'tool');
    eq(toolMsg.content, bigTool, 'bypass keeps original tool output');
  }
  /* anthropic tool_result compression */
  CAPTURED.length = 0;
  r = await call('POST', '/v1/messages', { headers: auth(), body: {
    model: 'claude-sonnet-4-5', max_tokens: 64,
    messages: [
      { role: 'user', content: 'run' },
      { role: 'assistant', content: [{ type: 'tool_use', id: 'tu_1', name: 'run', input: {} }] },
      { role: 'user', content: [{ type: 'tool_result', tool_use_id: 'tu_1', content: bigTool }] },
    ],
  }});
  eq(r.status, 200, 'anthropic tool_result chat 200');
  {
    const up = CAPTURED[CAPTURED.length - 1];
    const tr = up.body.messages[2].content[0];
    ok(typeof tr.content === 'string' && tr.content.length < bigTool.length * 0.5, 'anthropic tool_result compressed');
  }
  /* settings: tokenSaver off */
  await callJson('PUT', '/api/admin/settings', { headers: H, body: { tokenSaver: 'off' } });
  CAPTURED.length = 0;
  r = await call('POST', '/v1/chat/completions', { headers: auth(), body: toolBody });
  eq(r.status, 200, 'tokenSaver off chat 200');
  eq(CAPTURED[CAPTURED.length - 1].body.messages.find(m => m.role === 'tool').content, bigTool, 'tokenSaver=off keeps original');
  await callJson('PUT', '/api/admin/settings', { headers: H, body: { tokenSaver: 'balanced' } });

  console.log('== V3-F. output style ==');
  await callJson('PUT', '/api/admin/settings', { headers: H, body: { outputStyle: 'concise' } });
  CAPTURED.length = 0;
  r = await callJson('POST', '/v1/chat/completions', { headers: auth(), body: { model: 'gpt-4o', messages: [{ role: 'user', content: 'style-test' }] } });
  eq(r.res.status, 200, 'output style chat 200');
  {
    const up = CAPTURED[CAPTURED.length - 1];
    ok(up.body.messages[0].role === 'system' && /concise/i.test(up.body.messages[0].content), 'concise system prompt injected');
  }
  CAPTURED.length = 0;
  r = await callJson('POST', '/v1/messages', { headers: auth(), body: { model: 'claude-sonnet-4-5', max_tokens: 32, messages: [{ role: 'user', content: 'style-anth' }] } });
  eq(r.res.status, 200, 'output style anthropic 200');
  ok(/concise/i.test(CAPTURED[CAPTURED.length - 1].body.system || ''), 'anthropic system prompt injected');
  await callJson('PUT', '/api/admin/settings', { headers: H, body: { outputStyle: 'off' } });

  console.log('== V3-G. hedged requests (fastest channel wins) ==');
  r = await callJson('POST', '/api/admin/providers', { headers: H, body: { name: 'Slow', preset: 'custom', type: 'openai', baseUrl: 'https://api.slow.test', keys: 'sk-slow', models: 'hedge-model', priority: 20 } });
  const SLOW_ID = r.j.provider.id;
  r = await callJson('POST', '/api/admin/providers', { headers: H, body: { name: 'Fast', preset: 'custom', type: 'openai', baseUrl: 'https://api.fast.test', keys: 'sk-fast', models: 'hedge-model', priority: 0 } });
  const FAST_ID = r.j.provider.id;
  await callJson('PUT', '/api/admin/settings', { headers: H, body: { hedgeMs: 80 } });
  CAPTURED.length = 0;
  const t0 = Date.now();
  r = await callJson('POST', '/v1/chat/completions', { headers: auth(), body: { model: 'hedge-model', messages: [{ role: 'user', content: 'hedge-me' }] } });
  const elapsed = Date.now() - t0;
  eq(r.res.status, 200, 'hedged chat 200');
  ok(elapsed < 400, 'hedged request finished fast (' + elapsed + 'ms < 400ms)');
  ok(r.j.choices[0].message.content.startsWith('PONG:hedge-me'), 'hedged response content');
  ok(CAPTURED.some(c => c.url.includes('api.slow.test')) && CAPTURED.some(c => c.url.includes('api.fast.test')), 'both channels raced');
  await callJson('PUT', '/api/admin/settings', { headers: H, body: { hedgeMs: 0 } });
  await call('DELETE', '/api/admin/providers/' + SLOW_ID, { headers: H });
  await call('DELETE', '/api/admin/providers/' + FAST_ID, { headers: H });

  console.log('== V3-H. per-account RPM limit ==');
  r = await callJson('POST', '/api/admin/providers', { headers: H, body: {
    name: 'RpmProv', preset: 'custom', type: 'openai', baseUrl: 'https://api.mockgpt.test',
    keys: [{ value: 'sk-rpm-1', label: 'rpm-1', rpmLimit: 1 }, { value: 'sk-rpm-2', label: 'rpm-2', rpmLimit: 1 }],
    models: 'rpm-model',
  }});
  const RPM_ID = r.j.provider.id;
  eq(r.j.provider.keys[0].rpmLimit, 1, 'per-key rpmLimit saved');
  CAPTURED.length = 0;
  for (let i = 0; i < 2; i++) {
    r = await callJson('POST', '/v1/chat/completions', { headers: auth(), body: { model: 'rpm-model', messages: [{ role: 'user', content: 'rpm-' + i }] } });
    eq(r.res.status, 200, 'rpm chat ' + i + ' → 200');
  }
  const rpmAuths = CAPTURED.filter(c => c.url.includes('api.mockgpt.test')).map(c => c.headers['authorization']);
  ok(rpmAuths.includes('Bearer sk-rpm-1') && rpmAuths.includes('Bearer sk-rpm-2'), 'second request rotated to the other key (per-key RPM): ' + rpmAuths.join(','));
  await call('DELETE', '/api/admin/providers/' + RPM_ID, { headers: H });

  console.log('== V3-I. relay endpoint + client routing ==');
  ENV.RELAY_TOKEN = 'relay-secret';
  r = await callJson('GET', '/api/relay');
  ok(r.j.ok && r.j.relay === true, 'relay health ok');
  r = await callJson('POST', '/api/relay', { headers: { 'X-Relay-Token': 'wrong' }, body: { url: 'https://api.mockgpt.test/v1/chat/completions' } });
  eq(r.res.status, 401, 'relay rejects wrong token');
  eq(r.res.headers.get('X-Relay-Error'), '1', 'relay error flagged');
  r = await callJson('POST', '/api/relay', { headers: { 'X-Relay-Token': 'relay-secret' }, body: { url: 'http://127.0.0.1:11434/v1/chat/completions' } });
  eq(r.res.status, 403, 'relay blocks private targets');
  r = await callJson('POST', '/api/relay', { headers: { 'X-Relay-Token': 'relay-secret' }, body: {
    url: 'https://api.mockgpt.test/v1/chat/completions', method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer sk-relay' },
    body: JSON.stringify({ model: 'gpt-4o', messages: [{ role: 'user', content: 'via-relay' }] }),
  }});
  eq(r.res.status, 200, 'relay forwards to upstream');
  ok(r.j.choices && r.j.choices[0].message.content.startsWith('PONG:via-relay'), 'relay response body passed through');
  /* engine client routing through relay */
  await callJson('PUT', '/api/admin/settings', { headers: H, body: { relayEnabled: true, relayUrl: 'https://relay.test', relayToken: 'relay-secret' } });
  CAPTURED.length = 0;
  r = await callJson('POST', '/v1/chat/completions', { headers: auth(), body: { model: 'gpt-4o', messages: [{ role: 'user', content: 'client-relay' }] } });
  eq(r.res.status, 200, 'chat via relay 200');
  ok(r.j.choices[0].message.content.startsWith('PONG:client-relay'), 'chat via relay content');
  ok(CAPTURED.some(c => c.url.startsWith('https://relay.test/api/relay')), 'engine called relay endpoint');
  /* relay auth failure must not invalidate provider keys */
  await callJson('PUT', '/api/admin/settings', { headers: H, body: { relayToken: 'wrong-token' } });
  r = await callJson('POST', '/v1/chat/completions', { headers: auth(), body: { model: 'gpt-4o', messages: [{ role: 'user', content: 'relay-fail' }] } });
  ok(r.res.status >= 400, 'relay auth failure surfaces error');
  await flush();
  r = await callJson('GET', '/api/admin/providers/' + PROV_OPENAI, { headers: H });
  ok(r.j.provider.keys.every(k => k.status !== 'invalid'), 'relay failure did not invalidate provider keys');
  await callJson('PUT', '/api/admin/settings', { headers: H, body: { relayEnabled: false, relayUrl: '', relayToken: '' } });
  delete ENV.RELAY_TOKEN;

  console.log('== V3-J. tunnel/system/settings/stats ==');
  r = await callJson('GET', '/api/admin/tunnel', { headers: H });
  ok(r.j.ok && r.j.available === false && r.j.runtime === 'worker', 'tunnel endpoint reports worker runtime');
  r = await callJson('POST', '/api/admin/tunnel', { headers: H, body: { action: 'start' } });
  eq(r.res.status, 400, 'tunnel start unavailable on worker');
  r = await callJson('GET', '/api/admin/system', { headers: H });
  ok(r.j.ok && r.j.runtime === 'worker' && r.j.version === '3.3.0', 'system endpoint reports runtime + version');
  r = await callJson('GET', '/api/admin/agents', { headers: H });
  ok(r.j.ok && r.j.supported === false && r.j.runtime === 'worker', 'agents endpoint reports Node-only on Worker');
  r = await callJson('POST', '/api/admin/agents/import', { headers: H, body: { agent: 'opencode' } });
  eq(r.res.status, 400, 'agents import unavailable on Worker');
  r = await callJson('POST', '/api/admin/local/add', { headers: H, body: { serverId: 'ollama' } });
  eq(r.res.status, 400, 'local model add unavailable on Worker');
  r = await callJson('PUT', '/api/admin/settings', { headers: H, body: { tokenSaver: 'aggressive', outputStyle: 'lazy', hedgeMs: 120 } });
  ok(r.j.settings.tokenSaver === 'aggressive' && r.j.settings.outputStyle === 'lazy' && r.j.settings.hedgeMs === 120, 'new settings round-trip');
  await callJson('PUT', '/api/admin/settings', { headers: H, body: { tokenSaver: 'balanced', outputStyle: 'off', hedgeMs: 0 } });
  await flush();
  r = await callJson('GET', '/api/admin/stats?days=14', { headers: H });
  ok(r.j.totals.tokensSaved > 0, 'stats totals.tokensSaved > 0: ' + r.j.totals.tokensSaved);
  ok(Array.isArray(r.j.keyUsage) && r.j.keyUsage.length > 0, 'stats keyUsage populated');
  r = await callJson('GET', '/api/admin/providers', { headers: H });
  const cfProv = r.j.providers.find(p => p.id === CF_ID);
  ok(cfProv.keys.some(k => k.usedRequests > 0), 'provider keys carry usage counters');
  /* import restores combos */
  await call('DELETE', '/api/admin/combos/' + COMBO_ID, { headers: H });
  r = await callJson('POST', '/api/admin/import', { headers: H, body: snapshot });
  ok(r.j.ok && r.j.combos >= 1, 'import restores combos');
  r = await callJson('GET', '/api/admin/combos', { headers: H });
  ok(r.j.combos.some(c => c.name === 'smart-stack'), 'combo restored after import');

  restore();
  console.log(`\n========== V3 RESULT: ${PASS} passed, ${FAIL} failed ==========`);
  if (FAILURES.length) { console.log('Failures:'); for (const f of FAILURES) console.log(' -', f); process.exit(1); }
}
main().catch(e => { console.error('HARNESS ERROR', e); process.exit(2); });
