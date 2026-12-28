/* API Router v3.2 — system agents & local models detection tests:
   fake home configs for Claude Code / Codex / Cline / opencode / DeepSeek Harness /
   Hermes / Antigravity, local model servers + disk models, import payloads,
   admin API integration and key redaction. */
import { spawn } from 'child_process';
import http from 'http';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';

const NODE_DIR = fileURLToPath(new URL('../node', import.meta.url));
let PASS = 0, FAIL = 0;
const ok = (cond, name) => { if (cond) { PASS++; console.log('  ✓', name); } else { FAIL++; console.error('  ✗ FAIL:', name); } };

const TMP = path.join(os.tmpdir(), 'api-router-agents-test-' + Date.now());
fs.mkdirSync(TMP, { recursive: true });

const b64u = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
const fakeJwt = (claims) => b64u({ alg: 'none', typ: 'JWT' }) + '.' + b64u(claims) + '.sig';

function writeFile(file, content) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, typeof content === 'string' ? content : JSON.stringify(content, null, 2));
}

const SECRETS = {
  claude: 'sk-ant-claude-test-123',
  codex: 'sk-openai-codex-test-456',
  codexLocal: 'sk-codex-local-test-789',
  cline: 'sk-cline-test-111',
  clineDeepseek: 'sk-cline-deepseek-222',
  opencodeCustom: 'sk-opencode-custom-333',
  opencodeZen: 'zen-key-test-444',
  opencodeAnthropic: 'sk-opencode-anthropic-555',
  dshDeepseek: 'sk-dsh-deepseek-666',
  dshAvalai: 'sk-dsh-avalai-777',
  dshGlm: 'sk-dsh-glm-888',
  hermes: 'hermes-key-test-999',
  gemini: 'gemini-test-key-000',
};

function buildFakeHome(home, platform) {
  const isWin = platform === 'win32';
  // Claude Code
  writeFile(path.join(home, '.claude', '.credentials.json'), {
    claudeAiOauth: { accessToken: 'claude-access-token', refreshToken: 'r', expiresAt: Date.now() + 3600000, subscriptionType: 'max', rateLimitTier: 'default_claude_max_20x' },
  });
  writeFile(path.join(home, '.claude.json'), {
    oauthAccount: { emailAddress: 'claude@example.com', organizationType: 'claude_max', organizationRateLimitTier: 'default_claude_max_20x' },
  });
  writeFile(path.join(home, '.claude', 'settings.json'), { model: 'claude-sonnet-4-5', env: { ANTHROPIC_API_KEY: SECRETS.claude } });
  // Codex
  writeFile(path.join(home, '.codex', 'auth.json'), {
    OPENAI_API_KEY: SECRETS.codex,
    tokens: { id_token: fakeJwt({ email: 'codex@example.com', 'https://api.openai.com/auth': { chatgpt_plan_type: 'pro', chatgpt_account_id: 'acct-1' } }), access_token: 'codex-access' },
  });
  writeFile(path.join(home, '.codex', 'config.toml'), [
    'model = "gpt-5-codex"',
    'model_provider = "localgw"',
    '',
    '[model_providers.localgw]',
    'name = "Local GW"',
    'base_url = "https://codex-gw.example.com/v1"',
    'env_key = "CODEX_LOCAL_KEY"',
    '',
  ].join('\n'));
  // Cline CLI
  writeFile(path.join(home, '.cline', 'data', 'settings', 'providers.json'), {
    version: 1,
    lastUsedProvider: 'openai-compatible',
    providers: {
      cline: { settings: { provider: 'cline', model: 'anthropic/claude-sonnet-5.5' } },
      'openai-compatible': { settings: { provider: 'openai-compatible', apiKey: SECRETS.cline, model: 'claude-haiku-5-5', baseUrl: 'https://api.avalai.ir/v1' } },
      deepseek: { settings: { provider: 'deepseek', apiKey: SECRETS.clineDeepseek, model: 'deepseek-flash' } },
    },
  });
  // opencode
  writeFile(path.join(home, '.config', 'opencode', 'opencode.json'), {
    model: 'myprov/free-model',
    provider: {
      myprov: { name: 'My Provider', npm: '@ai-sdk/openai-compatible', options: { baseURL: 'https://myprov.example.com/v1', apiKey: SECRETS.opencodeCustom }, models: { 'free-model': {}, 'other-model': {} } },
    },
    providers: {
      avalai: { name: 'AvalAI', env: ['AVALAI_API_KEY'], settings: { baseURL: 'https://api.avalai.ir/v1' }, models: { 'gemini-4-neon': {} } },
    },
  });
  writeFile(path.join(home, '.local', 'share', 'opencode', 'auth.json'), {
    opencode: { type: 'api', key: SECRETS.opencodeZen },
    anthropic: { type: 'api', key: SECRETS.opencodeAnthropic },
    'github-copilot': { type: 'oauth', access: 'oauth-access-token' },
  });
  // DeepSeek Harness
  writeFile(path.join(home, '.dsh', '.credentials.yaml'), [
    'version: 1',
    'records:',
    '  deepseek-account-platform/default:',
    '    kind: grant',
    '    payload:',
    '      token: secret-account-token',
    'refs:',
    '  DEEPSEEK_API_KEY: ' + SECRETS.dshDeepseek,
    '  AVALAI_API_KEY: ' + SECRETS.dshAvalai,
    '  GLM_API_KEY: ' + SECRETS.dshGlm,
    '  UNKNOWN_VENDOR_KEY: unknown-secret',
    '',
  ].join('\n'));
  // Hermes
  const hermesDir = isWin ? path.join(home, 'AppData', 'Local', 'hermes') : path.join(home, '.hermes');
  writeFile(path.join(hermesDir, 'config.yaml'), [
    '_config_version: 61',
    'model:',
    '  default: auto/coding:free',
    '  provider: freellm',
    '  base_url: https://www.freeai.com/api/v1',
    'providers:',
    '  freellm:',
    '    name: freellm',
    '    base_url: https://www.freeai.com/api/v1',
    '    model: auto/coding:free',
    '    models:',
    '      auto/coding:free: {}',
    '      auto/chat:free: {}',
    '',
  ].join('\n'));
  writeFile(path.join(hermesDir, '.env'), 'HERMES_PROVIDER_FREELLM_ABC_API_KEY=' + SECRETS.hermes + '\n');
  writeFile(path.join(hermesDir, 'auth.json'), { version: 1, providers: ['nous'], credential_pool: ['nous'] });
  // Antigravity
  writeFile(path.join(home, '.gemini', 'antigravity', 'antigravity_state.pbtxt'), 'last_selected_agent_model: MODEL_PLACEHOLDER_M526\n');
  writeFile(path.join(home, '.gemini', 'oauth_creds.json'), { access_token: 'google-oauth-access', refresh_token: 'google-refresh' });
  writeFile(path.join(home, '.gemini', 'google_accounts.json'), { email: 'antigravity@example.com' });
  // Local model files on disk
  writeFile(path.join(home, '.ollama', 'models', 'manifests', 'registry.ollama.ai', 'library', 'llama3.2', '1b'), '{}');
  writeFile(path.join(home, '.ollama', 'models', 'manifests', 'registry.ollama.ai', 'library', 'qwen3', '8b'), '{}');
  writeFile(path.join(home, '.lmstudio', 'models', 'org', 'model.gguf'), 'GGUF');
  writeFile(path.join(home, '.cache', 'huggingface', 'hub', 'models--org--name', 'config.json'), '{}');
}

/* ---------- mock servers: opencode Zen + Ollama ---------- */
const zen = http.createServer((req, res) => {
  if (req.url === '/models') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({
      object: 'list',
      data: [
        { id: 'big-pickle', cost: { text: { input: { price: 0 }, output: { price: 0 } } }, api: { 'chat-completions': {} } },
        { id: 'deepseek-v4.1-flash-free', cost: { text: { input: { price: 0 }, output: { price: 0 } } }, api: { 'chat-completions': {} } },
        { id: 'paid-model', cost: { text: { input: { price: 1 }, output: { price: 2 } } }, api: { 'chat-completions': {} } },
        { id: 'claude-fable-5', cost: { text: { input: { price: 10 }, output: { price: 50 } } }, api: { messages: {} } },
      ],
    }));
  }
  res.writeHead(404); res.end('{}');
});
const ollama = http.createServer((req, res) => {
  if (req.url === '/api/tags') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ models: [{ name: 'llama3.2:1b', size: 1000, details: { parameter_size: '1B', quantization_level: 'Q4' } }] }));
  }
  if (req.url === '/v1/models') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ data: [{ id: 'llama3.2:1b' }] }));
  }
  res.writeHead(404); res.end('{}');
});
await new Promise(r => zen.listen(0, '127.0.0.1', r));
await new Promise(r => ollama.listen(0, '127.0.0.1', r));
const ZEN_BASE = 'http://127.0.0.1:' + zen.address().port;
const OLLAMA_PORT = ollama.address().port;

let serverProc = null;
try {
  const { createAgentScanner, parseYamlLite, decodeJwtPayload, claudePlanLabel, codexPlanLabel } = await import('../node/agents.js');

  console.log('== agents: helpers ==');
  ok(claudePlanLabel('default_claude_max_20x', 'max') === 'Max 20x', 'claudePlanLabel parses max tier');
  ok(claudePlanLabel('', 'pro') === 'Pro', 'claudePlanLabel parses pro');
  ok(codexPlanLabel('pro') === 'Pro' && codexPlanLabel('team') === 'Team', 'codexPlanLabel maps plan types');
  const jwt = decodeJwtPayload(fakeJwt({ email: 'a@b.c', 'https://api.openai.com/auth': { chatgpt_plan_type: 'plus' } }));
  ok(jwt && jwt.email === 'a@b.c' && jwt['https://api.openai.com/auth'].chatgpt_plan_type === 'plus', 'decodeJwtPayload reads claims');
  const yaml = parseYamlLite('model:\n  default: auto/coding:free\n  provider: freellm\nproviders:\n  freellm:\n    base_url: https://www.freeai.com/api/v1\n    models:\n      auto/coding:free: {}\n');
  ok(yaml.model.default === 'auto/coding:free' && yaml.providers.freellm.base_url === 'https://www.freeai.com/api/v1' && yaml.providers.freellm.models['auto/coding:free'] !== undefined, 'parseYamlLite handles nested maps and colons in keys');

  console.log('== agents: detection (fake home) ==');
  const home = path.join(TMP, 'home-unit');
  buildFakeHome(home, 'linux');
  const scanner = createAgentScanner({
    home, platform: 'linux',
    env: { PATH: '', HOME: home, OPENCODE_ZEN_BASE: ZEN_BASE, GEMINI_API_KEY: SECRETS.gemini, CODEX_LOCAL_KEY: SECRETS.codexLocal },
    localTargets: [
      { id: 'ollama', name: 'Ollama', kind: 'ollama', baseUrl: 'http://127.0.0.1:' + OLLAMA_PORT, api: '/api/tags' },
      { id: 'lmstudio', name: 'LM Studio', kind: 'openai', baseUrl: 'http://127.0.0.1:1', api: '/v1/models' },
    ],
  });
  const scan = await scanner.scan({ refresh: true });
  ok(scan.supported === true && scan.agents.length === 7, 'scan returns 7 agents');
  const byId = Object.fromEntries(scan.agents.map(a => [a.id, a]));
  ok(scan.agents.every(a => a.installed === true), 'all 7 agents detected as installed');
  ok(byId.claude.plan.label === 'Max 20x' && byId.claude.plan.email === 'claude@example.com' && byId.claude.plan.loggedIn === true, 'Claude Code plan: Max 20x + email');
  ok(byId.codex.plan.label === 'Pro' && byId.codex.plan.email === 'codex@example.com' && byId.codex.plan.model === 'gpt-5-codex', 'Codex plan: Pro + email + model');
  ok(byId.cline.plan.lastUsedProvider === 'openai-compatible' && byId.cline.providers.length === 2, 'Cline providers detected');
  ok(byId.opencode.plan.model === 'myprov/free-model' && byId.opencode.plan.freeModels === 2, 'opencode model + free models count');
  ok(byId.opencode.providers.some(p => p.id === 'opencode-free' && p.models.includes('big-pickle') && !p.models.includes('paid-model')), 'opencode free models filtered (only free chat models)');
  ok(byId.dsh.plan.account === true && byId.dsh.plan.keys.includes('DEEPSEEK_API_KEY') && byId.dsh.providers.length === 3, 'DeepSeek Harness account + mapped keys');
  ok(byId.hermes.plan.label === 'freellm · auto/coding:free' && byId.hermes.providers.some(p => p.baseUrl === 'https://www.freeai.com/api/v1' && p.hasKey), 'Hermes provider + model detected');
  ok(byId.antigravity.plan.loggedIn === true && byId.antigravity.plan.email === 'antigravity@example.com' && byId.antigravity.plan.model === '', 'Antigravity login + email (placeholder model hidden)');
  const scanText = JSON.stringify(scan);
  const leaked = Object.values(SECRETS).filter(v => scanText.includes(v));
  ok(leaked.length === 0, 'scan output never exposes raw API keys' + (leaked.length ? ' (leaked ' + leaked.length + ')' : ''));
  ok(scan.local.servers.find(s => s.id === 'ollama').running === true && scan.local.servers.find(s => s.id === 'ollama').models[0].id === 'llama3.2:1b', 'local Ollama server probed');
  ok(scan.local.servers.find(s => s.id === 'lmstudio').running === false, 'offline local server reported as offline');
  const diskNames = scan.local.diskModels.map(m => m.source + ':' + m.name);
  ok(diskNames.includes('ollama:llama3.2:1b') && diskNames.includes('ollama:qwen3:8b'), 'Ollama disk models detected');
  ok(diskNames.includes('lmstudio:org/model') && diskNames.includes('huggingface:org/name'), 'LM Studio + HuggingFace disk models detected');

  console.log('== agents: import payloads ==');
  const impClaude = await scanner.importAgent('claude');
  ok(impClaude.providers.length === 1 && impClaude.providers[0].baseUrl === 'https://api.anthropic.com' && impClaude.providers[0].keys[0].value === SECRETS.claude, 'claude import: Anthropic key');
  const impCodex = await scanner.importAgent('codex');
  ok(impCodex.providers.some(p => p.baseUrl === 'https://api.openai.com/v1' && p.keys[0].value === SECRETS.codex), 'codex import: OpenAI key');
  ok(impCodex.providers.some(p => p.baseUrl === 'https://codex-gw.example.com/v1' && p.keys[0].value === SECRETS.codexLocal), 'codex import: custom model provider');
  const impCline = await scanner.importAgent('cline');
  ok(impCline.providers.some(p => p.baseUrl === 'https://api.avalai.ir/v1' && p.keys[0].value === SECRETS.cline), 'cline import: openai-compatible provider');
  ok(impCline.providers.some(p => p.baseUrl === 'https://api.deepseek.com/v1' && p.keys[0].value === SECRETS.clineDeepseek), 'cline import: deepseek provider');
  const impOpencode = await scanner.importAgent('opencode');
  ok(impOpencode.providers.some(p => p.baseUrl === 'https://myprov.example.com/v1' && p.models.includes('free-model')), 'opencode import: custom provider + models');
  ok(impOpencode.providers.some(p => p.baseUrl === 'https://api.anthropic.com' && p.keys[0].value === SECRETS.opencodeAnthropic), 'opencode import: auth.json API key');
  ok(impOpencode.providers.some(p => p.baseUrl === ZEN_BASE && p.keys[0].value === SECRETS.opencodeZen), 'opencode import: Zen provider uses auth key');
  ok(!impOpencode.providers.some(p => p.keys.some(k => k.value === 'oauth-access-token')), 'opencode import: OAuth tokens skipped');
  const impFree = await scanner.importAgent('opencode-free');
  ok(impFree.providers.length === 1 && impFree.providers[0].baseUrl === ZEN_BASE && impFree.providers[0].models.includes('big-pickle') && !impFree.providers[0].models.includes('paid-model'), 'opencode-free import: free models only');
  const impDsh = await scanner.importAgent('dsh');
  ok(impDsh.providers.length === 3 && impDsh.providers.some(p => p.baseUrl === 'https://api.deepseek.com/v1' && p.keys[0].value === SECRETS.dshDeepseek), 'dsh import: mapped ref keys');
  const impHermes = await scanner.importAgent('hermes');
  ok(impHermes.providers.some(p => p.baseUrl === 'https://www.freeai.com/api/v1' && p.keys[0].value === SECRETS.hermes && p.models.length === 2), 'hermes import: provider + .env key + models');
  const impAnti = await scanner.importAgent('antigravity');
  ok(impAnti.providers.some(p => p.baseUrl === 'https://generativelanguage.googleapis.com/v1beta' && p.keys[0].value === SECRETS.gemini), 'antigravity import: Gemini API key');
  const localPlan = await scanner.localProvider('ollama');
  ok(localPlan && localPlan.baseUrl === 'http://127.0.0.1:' + OLLAMA_PORT + '/v1' && localPlan.models.includes('llama3.2:1b'), 'localProvider builds Ollama provider payload');

  console.log('== agents: server integration ==');
  const srvApp = path.join(TMP, 'app');
  const srvData = path.join(TMP, 'data');
  const srvHome = path.join(TMP, 'home-srv');
  fs.mkdirSync(srvApp, { recursive: true });
  fs.mkdirSync(srvData, { recursive: true });
  for (const f of ['server.js', 'core.js', 'agents.js', 'updater.js', 'tunnel.js', 'proxy_fetch.js']) {
    fs.copyFileSync(path.join(NODE_DIR, f), path.join(srvApp, f));
  }
  fs.writeFileSync(path.join(srvApp, 'package.json'), JSON.stringify({ name: 'api-router', version: '3.2.0' }));
  buildFakeHome(srvHome, process.platform);
  const PORT = 18798;
  const srvEnv = {
    ...process.env,
    HOME: srvHome, USERPROFILE: srvHome,
    APPDATA: path.join(srvHome, 'AppData', 'Roaming'),
    LOCALAPPDATA: path.join(srvHome, 'AppData', 'Local'),
    XDG_CONFIG_HOME: '', XDG_DATA_HOME: '', XDG_CACHE_HOME: '',
    OPENCODE_ZEN_BASE: ZEN_BASE,
    OLLAMA_HOST: 'http://127.0.0.1:' + OLLAMA_PORT,
    GEMINI_API_KEY: SECRETS.gemini,
    CODEX_LOCAL_KEY: SECRETS.codexLocal,
    UPDATE_CHECK: '0',
    PORT: String(PORT), HOST: '127.0.0.1', DATA_DIR: srvData, ADMIN_PASSWORD: 'testpass123',
  };
  serverProc = spawn(process.execPath, ['server.js', '--no-proxy'], { cwd: srvApp, env: srvEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  let srvOut = '';
  serverProc.stdout.on('data', d => { srvOut += d.toString(); });
  serverProc.stderr.on('data', d => { srvOut += d.toString(); });
  const base = 'http://127.0.0.1:' + PORT;
  let up = false;
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(base + '/healthz'); if (r.ok) { up = true; break; } } catch { }
    await new Promise(r => setTimeout(r, 250));
  }
  ok(up, 'server started with agents scanner');
  if (!up) console.error('--- server output ---\n' + srvOut);
  if (up) {
    const login = await fetch(base + '/api/admin/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: 'testpass123' }) });
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const H = { cookie, 'X-API-Panel-Admin': '1', 'Content-Type': 'application/json' };
    let r = await fetch(base + '/api/admin/agents', { headers: H });
    let text = await r.text();
    let j = JSON.parse(text);
    ok(j.ok && j.supported === true && j.agents.length === 7, 'GET /api/admin/agents returns 7 agents');
    ok(j.local.servers.find(s => s.id === 'ollama').running === true, 'agents endpoint reports running Ollama');
    ok(!Object.values(SECRETS).some(v => text.includes(v)), 'agents endpoint response contains no raw keys');
    r = await fetch(base + '/api/admin/agents/import', { method: 'POST', headers: H, body: JSON.stringify({ agent: 'opencode-free' }) });
    j = await r.json();
    ok(j.ok && j.added.includes('opencode Zen (free)'), 'import opencode-free adds provider');
    const zenProv = (j.providers || []).find(p => p.baseUrl === ZEN_BASE);
    ok(zenProv && zenProv.models.includes('big-pickle') && zenProv.keys[0].value === SECRETS.opencodeZen, 'opencode Zen provider stored with key + free models');
    r = await fetch(base + '/api/admin/agents/import', { method: 'POST', headers: H, body: JSON.stringify({ agent: 'cline' }) });
    j = await r.json();
    ok(j.ok && j.added.length === 2, 'import cline adds 2 providers');
    r = await fetch(base + '/api/admin/agents/import', { method: 'POST', headers: H, body: JSON.stringify({ agent: 'cline' }) });
    j = await r.json();
    ok(j.ok && j.added.length === 0 && j.updated.length === 0 && j.skipped.length >= 2, 'second cline import is idempotent');
    r = await fetch(base + '/api/admin/local/add', { method: 'POST', headers: H, body: JSON.stringify({ serverId: 'ollama' }) });
    j = await r.json();
    ok(j.ok && j.added.includes('Ollama (local)'), 'local/add adds Ollama provider');
    const ollamaProv = (j.providers || []).find(p => p.baseUrl === 'http://127.0.0.1:' + OLLAMA_PORT + '/v1');
    ok(ollamaProv && ollamaProv.models.includes('llama3.2:1b'), 'Ollama provider stored with detected models');
    r = await fetch(base + '/api/admin/local/add', { method: 'POST', headers: H, body: JSON.stringify({ serverId: 'nope' }) });
    ok(r.status === 404, 'local/add rejects unknown server');
    r = await fetch(base + '/api/admin/agents/import', { method: 'POST', headers: H, body: JSON.stringify({ agent: 'dsh' }) });
    j = await r.json();
    ok(j.ok && j.added.includes('Z.ai GLM') && j.updated.length === 2, 'import dsh adds GLM and updates existing DeepSeek/AvalAI with new keys');
  }
} finally {
  if (serverProc) {
    try { serverProc.kill('SIGINT'); } catch { }
    await new Promise(res => { serverProc.on('exit', res); setTimeout(res, 2500); });
    try { serverProc.kill('SIGKILL'); } catch { }
  }
  zen.close();
  ollama.close();
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { }
}

console.log(`\n===== AGENTS RESULT: ${PASS} passed, ${FAIL} failed =====`);
process.exit(FAIL ? 1 : 0);
