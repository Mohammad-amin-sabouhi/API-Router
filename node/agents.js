/* =====================================================================
   API Router — local agent & local model detection (Node self-host)
   ---------------------------------------------------------------------
   Detects installed agentic coding apps and their plans/providers:
     Claude Code · Codex · Cline · opencode · DeepSeek Harness · Hermes · Antigravity
   and local model servers / model files (Ollama, LM Studio, llama.cpp, vLLM,
   Jan, GPT4All, KoboldCpp, text-generation-webui, HuggingFace cache).

   Zero dependencies. Never sends raw API keys to the client: scan() returns
   sanitized metadata, importAgent() builds provider payloads for the admin API.
   ===================================================================== */
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');

const PROVIDER_MAP = {
  openai: { name: 'OpenAI', baseUrl: 'https://api.openai.com/v1', type: 'openai' },
  anthropic: { name: 'Anthropic', baseUrl: 'https://api.anthropic.com', type: 'anthropic' },
  gemini: { name: 'Google Gemini', baseUrl: 'https://generativelanguage.googleapis.com/v1beta', type: 'gemini' },
  openrouter: { name: 'OpenRouter', baseUrl: 'https://openrouter.ai/api', type: 'openai' },
  groq: { name: 'Groq', baseUrl: 'https://api.groq.com/openai', type: 'openai' },
  deepseek: { name: 'DeepSeek', baseUrl: 'https://api.deepseek.com/v1', type: 'openai' },
  mistral: { name: 'Mistral', baseUrl: 'https://api.mistral.ai/v1', type: 'openai' },
  xai: { name: 'xAI (Grok)', baseUrl: 'https://api.x.ai/v1', type: 'openai' },
  together: { name: 'Together', baseUrl: 'https://api.together.xyz/v1', type: 'openai' },
  cerebras: { name: 'Cerebras', baseUrl: 'https://api.cerebras.ai/v1', type: 'openai' },
  fireworks: { name: 'Fireworks', baseUrl: 'https://api.fireworks.ai/inference/v1', type: 'openai' },
  sambanova: { name: 'SambaNova', baseUrl: 'https://api.sambanova.ai/v1', type: 'openai' },
  nebius: { name: 'Nebius AI Studio', baseUrl: 'https://api.studio.nebius.ai/v1', type: 'openai' },
  huggingface: { name: 'Hugging Face', baseUrl: 'https://router.huggingface.co/v1', type: 'openai' },
  glm: { name: 'Z.ai GLM', baseUrl: 'https://api.z.ai/api/paas/v4', type: 'openai' },
  minimax: { name: 'MiniMax', baseUrl: 'https://api.minimax.io/v1', type: 'openai' },
  moonshot: { name: 'Moonshot (Kimi)', baseUrl: 'https://api.moonshot.ai/v1', type: 'openai' },
  siliconflow: { name: 'SiliconFlow', baseUrl: 'https://api.siliconflow.cn/v1', type: 'openai' },
  dashscope: { name: 'Alibaba DashScope', baseUrl: 'https://dashscope-intl.aliyuncs.com/compatible-mode/v1', type: 'openai' },
  modelscope: { name: 'ModelScope', baseUrl: 'https://api-inference.modelscope.cn/v1', type: 'openai' },
  chutes: { name: 'Chutes', baseUrl: 'https://api.chutes.ai/v1', type: 'openai' },
  deepinfra: { name: 'DeepInfra', baseUrl: 'https://api.deepinfra.com/v1/openai', type: 'openai' },
  avalai: { name: 'AvalAI', baseUrl: 'https://api.avalai.ir/v1', type: 'openai' },
  github: { name: 'GitHub Models', baseUrl: 'https://models.github.ai/inference', type: 'openai' },
  scaleway: { name: 'Scaleway AI', baseUrl: 'https://api.scaleway.ai/v1', type: 'openai' },
  lambda: { name: 'Lambda Labs', baseUrl: 'https://api.lambdalabs.com/v1', type: 'openai' },
  featherless: { name: 'Featherless AI', baseUrl: 'https://api.featherless.ai/v1', type: 'openai' },
  kluster: { name: 'Kluster AI', baseUrl: 'https://api.kluster.ai/v1', type: 'openai' },
  ollama: { name: 'Ollama (local)', baseUrl: 'http://localhost:11434/v1', type: 'openai' },
  lmstudio: { name: 'LM Studio (local)', baseUrl: 'http://localhost:1234/v1', type: 'openai' },
  opencode: { name: 'opencode Zen', baseUrl: 'https://opencode.ai/zen/v1', type: 'openai' },
};

const ENV_KEY_MAP = {
  OPENAI_API_KEY: 'openai', ANTHROPIC_API_KEY: 'anthropic', GEMINI_API_KEY: 'gemini', GOOGLE_API_KEY: 'gemini',
  OPENROUTER_API_KEY: 'openrouter', GROQ_API_KEY: 'groq', DEEPSEEK_API_KEY: 'deepseek', MISTRAL_API_KEY: 'mistral',
  XAI_API_KEY: 'xai', TOGETHER_API_KEY: 'together', CEREBRAS_API_KEY: 'cerebras', FIREWORKS_API_KEY: 'fireworks',
  SAMBANOVA_API_KEY: 'sambanova', NEBIUS_API_KEY: 'nebius', HF_TOKEN: 'huggingface', HUGGINGFACE_API_KEY: 'huggingface',
  ZAI_API_KEY: 'glm', ZHIPU_API_KEY: 'glm', GLM_API_KEY: 'glm', MINIMAX_API_KEY: 'minimax', MOONSHOT_API_KEY: 'moonshot',
  KIMI_API_KEY: 'moonshot', SILICONFLOW_API_KEY: 'siliconflow', DASHSCOPE_API_KEY: 'dashscope', MODELSCOPE_API_KEY: 'modelscope',
  CHUTES_API_KEY: 'chutes', AVALAI_API_KEY: 'avalai', SCALEWAY_API_KEY: 'scaleway', LAMBDA_API_KEY: 'lambda',
  FEATHERLESS_API_KEY: 'featherless', KLUSTER_API_KEY: 'kluster', OPENCODE_API_KEY: 'opencode', DEEPINFRA_API_KEY: 'deepinfra',
};

const STATIC_ZEN_FREE = ['big-pickle', 'deepseek-v4.1-flash-free', 'mimo-v2.6-flash-free', 'nemotron-3-ultra-free', 'qwen3.6-plus-free', 'minimax-m3-free', 'north-mini-code-free'];

/* ---------- tiny helpers ---------- */
function exists(p) { try { return !!p && fs.existsSync(p); } catch { return false; } }
function readText(p) { try { return fs.readFileSync(p, 'utf8'); } catch { return ''; } }
function readJson(p) {
  try { return JSON.parse(readText(p).replace(/^\uFEFF/, '')); } catch { return null; }
}
function isLocalUrl(u) { return /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(:\d+)?(\/|$)/i.test(String(u || '')); }
function normUrl(u) { return String(u || '').trim().replace(/\/+$/, '').toLowerCase(); }
function uniqBy(arr, keyFn) {
  const seen = new Set();
  const out = [];
  for (const x of arr) {
    const k = keyFn(x);
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(x);
  }
  return out;
}

/* ---------- minimal YAML subset parser (maps, lists, scalars, inline {} / []) ---------- */
function parseYamlLite(text) {
  const rawLines = String(text || '').split(/\r?\n/);
  const lines = [];
  for (const raw of rawLines) {
    let line = raw;
    let inS = false, inD = false, cut = -1;
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (c === "'" && !inD) inS = !inS;
      else if (c === '"' && !inS) inD = !inD;
      else if (c === '#' && !inS && !inD && (i === 0 || /\s/.test(line[i - 1]))) { cut = i; break; }
    }
    if (cut >= 0) line = line.slice(0, cut);
    line = line.replace(/\s+$/, '');
    if (!line.trim() || line.trim() === '---') continue;
    const indent = line.match(/^ */)[0].length;
    lines.push({ indent, text: line.trim() });
  }
  const parseScalar = (s) => {
    s = String(s || '').trim();
    if (!s) return '';
    if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) return s.slice(1, -1);
    if (s === '{}') return {};
    if (s === '[]') return [];
    if (s === 'true') return true;
    if (s === 'false') return false;
    if (s === 'null' || s === '~') return null;
    if (/^-?\d+(\.\d+)?$/.test(s)) return Number(s);
    return s;
  };
  let i = 0;
  function parseBlock(indent) {
    if (i >= lines.length) return null;
    if (lines[i].text.startsWith('- ') || lines[i].text === '-') {
      const arr = [];
      while (i < lines.length && lines[i].indent === indent && (lines[i].text.startsWith('- ') || lines[i].text === '-')) {
        const rest = lines[i].text === '-' ? '' : lines[i].text.slice(2).trim();
        i++;
        if (!rest) {
          if (i < lines.length && lines[i].indent > indent) arr.push(parseBlock(lines[i].indent));
          else arr.push(null);
        } else if (/^[^:]+:(\s|$)/.test(rest) && !rest.startsWith('"') && !rest.startsWith("'")) {
          const obj = {};
          const m = rest.match(/^(.+?):(?:\s+(.*))?$/);
          if (m) {
            const k = m[1].trim().replace(/^["']|["']$/g, '');
            if ((m[2] || '').trim()) obj[k] = parseScalar(m[2]);
            else if (i < lines.length && lines[i].indent > indent) obj[k] = parseBlock(lines[i].indent);
            else obj[k] = null;
          }
          while (i < lines.length && lines[i].indent > indent) {
            const sub = parseBlock(lines[i].indent);
            if (sub && typeof sub === 'object' && !Array.isArray(sub)) Object.assign(obj, sub);
            else break;
          }
          arr.push(obj);
        } else {
          arr.push(parseScalar(rest));
        }
      }
      return arr;
    }
    const obj = {};
    while (i < lines.length && lines[i].indent === indent) {
      const line = lines[i].text;
      const m = line.match(/^(.+):(?:\s+(.*))?$/);
      if (!m) { i++; continue; }
      const key = m[1].trim().replace(/^["']|["']$/g, '');
      const rest = (m[2] || '').trim();
      i++;
      if (rest) obj[key] = parseScalar(rest);
      else if (i < lines.length && lines[i].indent > indent) obj[key] = parseBlock(lines[i].indent);
      else obj[key] = null;
    }
    return obj;
  }
  return parseBlock(lines.length ? lines[0].indent : 0) || {};
}

function parseDotEnv(text) {
  const out = {};
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const m = line.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!m) continue;
    let v = m[2].trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
    out[m[1]] = v;
  }
  return out;
}

function decodeJwtPayload(jwt) {
  try {
    const parts = String(jwt || '').split('.');
    if (parts.length < 2) return null;
    const b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64.length % 4 ? '='.repeat(4 - (b64.length % 4)) : '';
    return JSON.parse(Buffer.from(b64 + pad, 'base64').toString('utf8'));
  } catch { return null; }
}

function claudePlanLabel(tier, sub) {
  const t = String(tier || '').toLowerCase();
  const s = String(sub || '').toLowerCase();
  const m = t.match(/max[_-]?(\d+)x/) || s.match(/max[_-]?(\d+)x/);
  if (m) return 'Max ' + m[1] + 'x';
  if (t.includes('max') || s.includes('max')) return 'Max';
  if (t.includes('pro') || s.includes('pro')) return 'Pro';
  if (t.includes('team') || s.includes('team')) return 'Team';
  if (t.includes('enterprise') || s.includes('enterprise')) return 'Enterprise';
  if (t.includes('free') || s.includes('free')) return 'Free';
  return sub || tier || '';
}

function codexPlanLabel(plan) {
  const p = String(plan || '').toLowerCase();
  if (!p) return '';
  const map = { plus: 'Plus', pro: 'Pro', team: 'Team', business: 'Business', enterprise: 'Enterprise', free: 'Free', edu: 'Edu' };
  return map[p] || (p.charAt(0).toUpperCase() + p.slice(1));
}

function defaultLocalTargets(env) {
  const ollamaHost = String(env.OLLAMA_HOST || '').trim();
  let ollamaBase = 'http://127.0.0.1:11434';
  if (ollamaHost) {
    ollamaBase = /^https?:\/\//i.test(ollamaHost) ? ollamaHost : 'http://' + ollamaHost;
    ollamaBase = ollamaBase.replace(/\/+$/, '');
  }
  return [
    { id: 'ollama', name: 'Ollama', kind: 'ollama', baseUrl: ollamaBase, api: '/api/tags' },
    { id: 'lmstudio', name: 'LM Studio', kind: 'openai', baseUrl: 'http://127.0.0.1:1234', api: '/v1/models' },
    { id: 'llamacpp', name: 'llama.cpp', kind: 'openai', baseUrl: 'http://127.0.0.1:8080', api: '/v1/models' },
    { id: 'vllm', name: 'vLLM', kind: 'openai', baseUrl: 'http://127.0.0.1:8000', api: '/v1/models' },
    { id: 'jan', name: 'Jan', kind: 'openai', baseUrl: 'http://127.0.0.1:1337', api: '/v1/models' },
    { id: 'gpt4all', name: 'GPT4All', kind: 'openai', baseUrl: 'http://127.0.0.1:4891', api: '/v1/models' },
    { id: 'koboldcpp', name: 'KoboldCpp', kind: 'openai', baseUrl: 'http://127.0.0.1:5001', api: '/v1/models' },
    { id: 'textgen', name: 'text-generation-webui', kind: 'openai', baseUrl: 'http://127.0.0.1:5000', api: '/v1/models' },
  ];
}

function createAgentScanner(opts = {}) {
  const env = opts.env || process.env;
  const platform = opts.platform || process.platform;
  const home = opts.home || os.homedir();
  const fetchImpl = opts.fetchImpl || null;
  const zenBase = String(opts.zenBase || env.OPENCODE_ZEN_BASE || 'https://opencode.ai/zen/v1').replace(/\/+$/, '');
  const localTargets = opts.localTargets || defaultLocalTargets(env);
  const isWin = platform === 'win32';
  const appData = env.APPDATA || (isWin ? path.join(home, 'AppData', 'Roaming') : '');
  const localAppData = env.LOCALAPPDATA || (isWin ? path.join(home, 'AppData', 'Local') : '');
  const xdgConfig = env.XDG_CONFIG_HOME || path.join(home, '.config');
  const xdgData = env.XDG_DATA_HOME || path.join(home, '.local', 'share');
  const xdgCache = env.XDG_CACHE_HOME || path.join(home, '.cache');

  let cache = { at: 0, data: null };
  let zenCache = { at: 0, models: null };

  function which(bin) {
    const exts = isWin ? ['.exe', '.cmd', '.bat', '.ps1', ''] : [''];
    const dirs = String(env.PATH || env.Path || '').split(path.delimiter).filter(Boolean);
    const extra = isWin
      ? [path.join(localAppData, 'Programs'), path.join(appData, 'npm'), path.join(localAppData, 'Microsoft', 'WindowsApps'), path.join(home, '.local', 'bin'), path.join(home, 'scoop', 'shims'), path.join(home, '.bun', 'bin')]
      : [path.join(home, '.local', 'bin'), '/usr/local/bin', '/opt/homebrew/bin', '/usr/bin', path.join(home, '.bun', 'bin'), path.join(home, '.npm-global', 'bin'), path.join(home, '.cargo', 'bin'), path.join(home, 'go', 'bin')];
    for (const dir of [...dirs, ...extra]) {
      for (const ext of exts) {
        const p = path.join(dir, bin + ext);
        try { if (fs.existsSync(p) && fs.statSync(p).isFile()) return p; } catch { }
      }
    }
    return null;
  }

  async function fetchExternal(url, init = {}) {
    const timeoutMs = init.timeoutMs || 6000;
    const reqInit = { ...init, signal: AbortSignal.timeout(timeoutMs) };
    delete reqInit.timeoutMs;
    reqInit.headers = { 'User-Agent': 'api-router-agents', ...(init.headers || {}) };
    if (fetchImpl) {
      try { return await fetchImpl(url, reqInit); } catch (e) {
        try { return await fetch(url, reqInit); } catch { throw e; }
      }
    }
    return fetch(url, reqInit);
  }

  function getOpencodeZenKey() {
    const authFile = [path.join(xdgData, 'opencode', 'auth.json'), path.join(home, '.local', 'share', 'opencode', 'auth.json')].find(exists);
    const auth = authFile ? readJson(authFile) || {} : {};
    const entry = auth.opencode || auth['opencode-go'] || null;
    if (entry && (entry.key || entry.access)) return String(entry.key || entry.access);
    if (env.OPENCODE_API_KEY) return String(env.OPENCODE_API_KEY);
    return 'public';
  }

  async function fetchZenModels({ freeOnly = false, refresh = false } = {}) {
    if (!refresh && zenCache.models && Date.now() - zenCache.at < 5 * 60 * 1000) {
      return freeOnly ? zenCache.models.free : zenCache.models.all;
    }
    let list = [];
    try {
      const res = await fetchExternal(zenBase + '/models', { headers: { Authorization: 'Bearer ' + getOpencodeZenKey(), Accept: 'application/json' }, timeoutMs: 5000 });
      if (res.ok) {
        const j = await res.json();
        list = (j.data || []).map(m => {
          const c = m.cost && m.cost.text;
          const inp = c && c.input && (typeof c.input === 'object' ? c.input.price : c.input);
          const out = c && c.output && (typeof c.output === 'object' ? c.output.price : c.output);
          const isFree = (inp === 0 && out === 0) || /-free$/.test(String(m.id || '')) || m.id === 'big-pickle';
          const api = m.api && typeof m.api === 'object' ? Object.keys(m.api) : [];
          const chat = !api.length || api.includes('chat-completions');
          return { id: String(m.id || ''), free: isFree, chat };
        }).filter(m => m.id && m.chat);
      }
    } catch { }
    if (!list.length) list = STATIC_ZEN_FREE.map(id => ({ id, free: true, chat: true }));
    const all = list.map(m => m.id).slice(0, 120);
    const free = list.filter(m => m.free).map(m => m.id).slice(0, 60);
    zenCache = { at: Date.now(), models: { all, free: free.length ? free : STATIC_ZEN_FREE.slice() } };
    return freeOnly ? zenCache.models.free : zenCache.models.all;
  }

  /* ==================== agent detectors (internal, includes keys) ==================== */

  function detectClaude() {
    const bin = which('claude');
    const credFile = path.join(home, '.claude', '.credentials.json');
    const profileFile = path.join(home, '.claude.json');
    const settingsFile = path.join(home, '.claude', 'settings.json');
    const creds = readJson(credFile) || {};
    const oauth = creds.claudeAiOauth || null;
    const profile = readJson(profileFile) || {};
    const oauthAccount = profile.oauthAccount || null;
    const settings = readJson(settingsFile) || {};
    const envBlock = settings.env || {};
    const apiKey = envBlock.ANTHROPIC_API_KEY || env.ANTHROPIC_API_KEY || '';
    const baseUrl = envBlock.ANTHROPIC_BASE_URL || env.ANTHROPIC_BASE_URL || '';
    const tier = (oauthAccount && (oauthAccount.userRateLimitTier || oauthAccount.organizationRateLimitTier)) || (oauth && oauth.rateLimitTier) || '';
    const sub = (oauth && oauth.subscriptionType) || (oauthAccount && oauthAccount.organizationType) || '';
    const planLabel = claudePlanLabel(tier, sub);
    const loggedIn = !!(oauth && oauth.accessToken) || !!oauthAccount;
    const email = (oauthAccount && oauthAccount.emailAddress) || '';
    const expiresAt = oauth && oauth.expiresAt ? Number(oauth.expiresAt) : null;
    const configPaths = [credFile, profileFile, settingsFile].filter(exists);
    const providers = [];
    if (apiKey) {
      providers.push({
        id: 'anthropic', name: 'Anthropic', baseUrl: baseUrl || PROVIDER_MAP.anthropic.baseUrl, type: 'anthropic',
        model: settings.model || '', models: [], hasKey: true, keySource: 'Claude Code settings/env', importable: true, key: apiKey,
      });
    }
    return {
      id: 'claude', name: 'Claude Code',
      installed: !!(bin || configPaths.length),
      binary: bin ? { path: bin } : null,
      configPaths,
      plan: { label: planLabel || (loggedIn ? 'Logged in' : ''), loggedIn, email, subscription: sub || '', tier: tier || '', expiresAt, model: settings.model || '' },
      providers,
      importable: providers.some(p => p.importable),
      notes: loggedIn && !apiKey ? ['oauth_only'] : [],
    };
  }

  function detectCodex() {
    const codexHome = env.CODEX_HOME || path.join(home, '.codex');
    const bin = which('codex');
    const authFile = path.join(codexHome, 'auth.json');
    const configFile = path.join(codexHome, 'config.toml');
    const auth = readJson(authFile) || {};
    const tokens = auth.tokens || null;
    const idToken = tokens && tokens.id_token ? decodeJwtPayload(tokens.id_token) : null;
    const authClaim = (idToken && idToken['https://api.openai.com/auth']) || {};
    const profileClaim = (idToken && idToken['https://api.openai.com/profile']) || {};
    const email = (idToken && idToken.email) || profileClaim.email || '';
    const planType = authClaim.chatgpt_plan_type || '';
    const apiKey = auth.OPENAI_API_KEY || env.OPENAI_API_KEY || '';
    const configText = readText(configFile);
    const model = (configText.match(/^\s*model\s*=\s*["']([^"']+)["']/m) || [])[1] || '';
    const modelProvider = (configText.match(/^\s*model_provider\s*=\s*["']([^"']+)["']/m) || [])[1] || '';
    const customProviders = [];
    const re = /\[model_providers\.([^\]]+)\]([\s\S]*?)(?=\n\[|$)/g;
    let m;
    while ((m = re.exec(configText))) {
      const id = m[1].trim().replace(/^["']|["']$/g, '');
      const body = m[2];
      const name = (body.match(/^\s*name\s*=\s*["']([^"']+)["']/m) || [])[1] || id;
      const baseUrl = (body.match(/^\s*base_url\s*=\s*["']([^"']+)["']/m) || [])[1] || '';
      const envKey = (body.match(/^\s*env_key\s*=\s*["']([^"']+)["']/m) || [])[1] || '';
      const key = envKey ? (env[envKey] || '') : '';
      if (baseUrl) customProviders.push({ id, name, baseUrl, envKey, key });
    }
    const providers = [];
    if (apiKey) {
      providers.push({ id: 'openai', name: 'OpenAI', baseUrl: PROVIDER_MAP.openai.baseUrl, type: 'openai', model, models: model ? [model] : [], hasKey: true, keySource: 'Codex auth/env', importable: true, key: apiKey });
    }
    for (const cp of customProviders) {
      providers.push({
        id: cp.id, name: 'Codex · ' + cp.name, baseUrl: cp.baseUrl, type: 'openai', model, models: model ? [model] : [],
        hasKey: !!cp.key, keySource: cp.envKey ? 'env ' + cp.envKey : '', importable: !!cp.key || isLocalUrl(cp.baseUrl), key: cp.key,
      });
    }
    const loggedIn = !!(tokens && tokens.access_token) || !!apiKey;
    const configPaths = [authFile, configFile].filter(exists);
    return {
      id: 'codex', name: 'Codex',
      installed: !!(bin || configPaths.length),
      binary: bin ? { path: bin } : null,
      configPaths,
      plan: { label: codexPlanLabel(planType) || (loggedIn ? 'ChatGPT' : ''), loggedIn, email, planType, authMode: tokens ? 'chatgpt' : apiKey ? 'api_key' : 'none', model, modelProvider },
      providers,
      importable: providers.some(p => p.importable),
      notes: tokens && !apiKey ? ['oauth_only'] : [],
    };
  }

  function mapClineProvider(providerId, baseUrl, apiKey, model) {
    const pid = String(providerId || '').toLowerCase();
    const models = model ? [model] : [];
    if (pid === 'cline') return null;
    if (pid === 'ollama') return { id: 'ollama', name: 'Ollama (local)', baseUrl: PROVIDER_MAP.ollama.baseUrl, type: 'openai', model, models, hasKey: true, keySource: 'Cline (local)', importable: true, key: 'ollama' };
    if (pid === 'lmstudio') return { id: 'lmstudio', name: 'LM Studio (local)', baseUrl: PROVIDER_MAP.lmstudio.baseUrl, type: 'openai', model, models, hasKey: true, keySource: 'Cline (local)', importable: true, key: 'lmstudio' };
    if (pid === 'openai-compatible' || pid === 'openai_compatible') {
      if (!baseUrl) return null;
      const key = apiKey || (isLocalUrl(baseUrl) ? 'local' : '');
      return { id: 'openai-compatible', name: 'Cline · OpenAI Compatible', baseUrl, type: 'openai', model, models, hasKey: !!key, keySource: 'Cline', importable: !!key, key };
    }
    const alias = {
      openai: 'openai', anthropic: 'anthropic', openrouter: 'openrouter', deepseek: 'deepseek', gemini: 'gemini', google: 'gemini',
      groq: 'groq', mistral: 'mistral', xai: 'xai', together: 'together', cerebras: 'cerebras', fireworks: 'fireworks',
      sambanova: 'sambanova', nebius: 'nebius', huggingface: 'huggingface', qwen: 'dashscope', dashscope: 'dashscope',
      moonshot: 'moonshot', zai: 'glm', zhipu: 'glm', glm: 'glm', minimax: 'minimax', siliconflow: 'siliconflow',
      chutes: 'chutes', deepinfra: 'deepinfra', avalai: 'avalai', scaleway: 'scaleway', lambda: 'lambda',
      featherless: 'featherless', kluster: 'kluster', modelscope: 'modelscope',
    };
    const preset = alias[pid];
    if (preset && PROVIDER_MAP[preset]) {
      const p = PROVIDER_MAP[preset];
      const key = apiKey || (isLocalUrl(baseUrl) ? 'local' : '');
      return { id: preset, name: p.name, baseUrl: baseUrl || p.baseUrl, type: p.type, model, models, hasKey: !!key, keySource: 'Cline', importable: !!key, key };
    }
    if (baseUrl) {
      const key = apiKey || (isLocalUrl(baseUrl) ? 'local' : '');
      return { id: pid || 'custom', name: 'Cline · ' + (pid || 'custom'), baseUrl, type: 'openai', model, models, hasKey: !!key, keySource: 'Cline', importable: !!key, key };
    }
    return null;
  }

  function detectCline() {
    const bin = which('cline');
    const clineHome = env.CLINE_HOME || path.join(home, '.cline');
    const providersFile = path.join(clineHome, 'data', 'settings', 'providers.json');
    const globalFile = path.join(clineHome, 'data', 'settings', 'global-settings.json');
    const data = readJson(providersFile) || {};
    const lastUsed = data.lastUsedProvider || '';
    const map = data.providers || {};
    const providers = [];
    const configured = [];
    for (const [pid, entry] of Object.entries(map)) {
      const s = (entry && entry.settings) || {};
      const providerId = s.provider || pid;
      configured.push({ id: providerId, model: s.model || '', baseUrl: s.baseUrl || '', hasKey: !!s.apiKey });
      const mapped = mapClineProvider(providerId, s.baseUrl || '', s.apiKey || '', s.model || '');
      if (mapped) providers.push(mapped);
    }
    const extDirs = [];
    const extRoots = [
      path.join(home, '.vscode', 'extensions'),
      path.join(home, '.vscode-server', 'extensions'),
      path.join(home, '.cursor', 'extensions'),
      path.join(home, '.windsurf', 'extensions'),
      isWin ? path.join(appData, 'Code', 'User', 'globalStorage', 'saoudrizwan.claude-dev') : null,
      platform === 'darwin' ? path.join(home, 'Library', 'Application Support', 'Code', 'User', 'globalStorage', 'saoudrizwan.claude-dev') : null,
      path.join(xdgConfig, 'Code', 'User', 'globalStorage', 'saoudrizwan.claude-dev'),
    ].filter(Boolean);
    for (const root of extRoots) {
      try {
        if (!fs.existsSync(root)) continue;
        if (root.endsWith('saoudrizwan.claude-dev')) { extDirs.push(root); continue; }
        for (const name of fs.readdirSync(root)) {
          if (/^saoudrizwan\.claude-dev-/i.test(name)) extDirs.push(path.join(root, name));
        }
      } catch { }
    }
    const configPaths = [providersFile, globalFile, ...extDirs].filter(exists);
    const installed = !!(bin || exists(providersFile) || extDirs.length);
    const last = configured.find(c => c.id === lastUsed) || configured[0] || null;
    return {
      id: 'cline', name: 'Cline',
      installed,
      binary: bin ? { path: bin } : null,
      configPaths,
      plan: {
        label: last ? (last.id + (last.model ? ' · ' + last.model : '')) : (installed ? 'Installed' : ''),
        loggedIn: configured.some(c => c.hasKey || c.id === 'cline'),
        lastUsedProvider: lastUsed,
        providers: configured,
        extension: extDirs.length > 0,
      },
      providers,
      importable: providers.some(p => p.importable),
      notes: [],
    };
  }

  function mapOpencodeAuthProvider(pid, entry) {
    const id = String(pid || '').toLowerCase();
    if (!entry || typeof entry !== 'object') return null;
    const type = entry.type || 'api';
    const key = entry.key || entry.access || '';
    if (type === 'oauth' && !entry.key) return null;
    if (id === 'opencode' || id === 'opencode-go') {
      return { id: 'opencode', name: 'opencode Zen', baseUrl: zenBase, type: 'openai', model: '', models: [], hasKey: !!key, keySource: 'opencode auth.json', importable: !!key, key };
    }
    const alias = {
      openai: 'openai', anthropic: 'anthropic', openrouter: 'openrouter', deepseek: 'deepseek', google: 'gemini', gemini: 'gemini',
      groq: 'groq', xai: 'xai', mistral: 'mistral', cerebras: 'cerebras', together: 'together', fireworks: 'fireworks',
      sambanova: 'sambanova', nebius: 'nebius', huggingface: 'huggingface', zai: 'glm', zhipu: 'glm', glm: 'glm',
      moonshot: 'moonshot', minimax: 'minimax', siliconflow: 'siliconflow', dashscope: 'dashscope', modelscope: 'modelscope',
      chutes: 'chutes', deepinfra: 'deepinfra', avalai: 'avalai', scaleway: 'scaleway', lambda: 'lambda',
      featherless: 'featherless', kluster: 'kluster',
    };
    const preset = alias[id];
    if (preset && PROVIDER_MAP[preset]) {
      const p = PROVIDER_MAP[preset];
      return { id: preset, name: p.name, baseUrl: p.baseUrl, type: p.type, model: '', models: [], hasKey: !!key, keySource: 'opencode auth.json', importable: !!key, key };
    }
    return null;
  }

  async function detectOpencode() {
    const bin = which('opencode');
    const configCandidates = [
      path.join(xdgConfig, 'opencode', 'opencode.json'),
      path.join(xdgConfig, 'opencode', 'opencode.jsonc'),
      path.join(home, '.config', 'opencode', 'opencode.json'),
      path.join(home, '.config', 'opencode', 'opencode.jsonc'),
    ];
    const configFile = configCandidates.find(exists) || null;
    const authCandidates = [
      path.join(xdgData, 'opencode', 'auth.json'),
      path.join(home, '.local', 'share', 'opencode', 'auth.json'),
    ];
    const authFile = authCandidates.find(exists) || null;
    const config = configFile ? readJson(configFile) || {} : {};
    const auth = authFile ? readJson(authFile) || {} : {};
    const providers = [];
    const customNames = [];
    const addCustom = (pid, p, kind) => {
      if (!p || typeof p !== 'object') return;
      const opts = p.options || p.settings || {};
      const baseUrl = String(opts.baseURL || opts.baseUrl || opts.base_url || '').trim();
      if (!baseUrl) return;
      let key = String(opts.apiKey || opts.api_key || p.apiKey || '').trim();
      if (!key && Array.isArray(p.env) && p.env.length) {
        for (const e of p.env) { if (env[e]) { key = String(env[e]); break; } }
      }
      if (!key && auth[pid] && (auth[pid].key || auth[pid].access)) key = String(auth[pid].key || auth[pid].access);
      const models = p.models && typeof p.models === 'object' ? Object.keys(p.models) : [];
      customNames.push(pid);
      providers.push({
        id: pid, name: 'opencode · ' + (p.name || pid), baseUrl, type: 'openai', model: '',
        models: models.slice(0, 80), hasKey: !!key, keySource: key ? 'opencode.json' : '', importable: !!key || isLocalUrl(baseUrl), key,
      });
    };
    for (const [pid, p] of Object.entries(config.provider || {})) addCustom(pid, p, 'provider');
    for (const [pid, p] of Object.entries(config.providers || {})) addCustom(pid, p, 'providers');
    for (const [pid, entry] of Object.entries(auth)) {
      if (customNames.includes(pid)) continue;
      const mapped = mapOpencodeAuthProvider(pid, entry);
      if (mapped) providers.push(mapped);
    }
    const freeModels = await fetchZenModels({ freeOnly: true });
    const zenKey = getOpencodeZenKey();
    providers.push({
      id: 'opencode-free', name: 'opencode Zen (free models)', baseUrl: zenBase, type: 'openai', model: '',
      models: freeModels, hasKey: true, keySource: zenKey === 'public' ? 'public (free)' : 'opencode auth', importable: true, key: zenKey, free: true,
    });
    const authList = Object.entries(auth).map(([pid, e]) => ({ id: pid, type: (e && e.type) || 'api', hasKey: !!(e && (e.key || e.access)) }));
    const configPaths = [configFile, authFile].filter(exists);
    const installed = !!(bin || configPaths.length);
    return {
      id: 'opencode', name: 'opencode',
      installed,
      binary: bin ? { path: bin } : null,
      configPaths,
      plan: {
        label: config.model ? String(config.model) : (installed ? 'opencode' : ''),
        loggedIn: authList.length > 0,
        model: config.model || '',
        auth: authList,
        customProviders: customNames,
        freeModels: freeModels.length,
      },
      providers,
      importable: true,
      notes: [],
    };
  }

  function detectDsh() {
    const dshHome = env.DSH_HOME || path.join(home, '.dsh');
    const bin = which('dsh');
    const credFile = path.join(dshHome, '.credentials.yaml');
    const settingsFile = path.join(dshHome, 'settings.yaml');
    const creds = parseYamlLite(readText(credFile)) || {};
    const refs = creds.refs && typeof creds.refs === 'object' ? creds.refs : {};
    const records = creds.records && typeof creds.records === 'object' ? creds.records : {};
    const accountLoggedIn = Object.keys(records).some(k => k.startsWith('deepseek-account-platform/'));
    const settings = parseYamlLite(readText(settingsFile)) || {};
    const model = (settings.model && (settings.model.default || settings.model)) || settings.model || '';
    const providers = [];
    for (const [name, value] of Object.entries(refs)) {
      if (!value || typeof value !== 'string') continue;
      const preset = ENV_KEY_MAP[name];
      if (!preset || !PROVIDER_MAP[preset]) continue;
      const p = PROVIDER_MAP[preset];
      providers.push({ id: preset, name: p.name, baseUrl: p.baseUrl, type: p.type, model: '', models: [], hasKey: true, keySource: 'dsh ' + name, importable: true, key: value });
    }
    const uniq = uniqBy(providers, p => normUrl(p.baseUrl));
    const configPaths = [credFile, settingsFile].filter(exists);
    const installed = !!(bin || configPaths.length);
    return {
      id: 'dsh', name: 'DeepSeek Harness',
      installed,
      binary: bin ? { path: bin } : null,
      configPaths,
      plan: {
        label: [accountLoggedIn ? 'DeepSeek account' : '', Object.keys(refs).length ? Object.keys(refs).length + ' keys' : ''].filter(Boolean).join(' · ') || (installed ? 'Installed' : ''),
        loggedIn: accountLoggedIn || Object.keys(refs).length > 0,
        account: accountLoggedIn,
        keys: Object.keys(refs),
        model: typeof model === 'string' ? model : '',
      },
      providers: uniq,
      importable: uniq.some(p => p.importable),
      notes: [],
    };
  }

  function detectHermes() {
    const hermesHome = env.HERMES_HOME || (isWin ? path.join(localAppData, 'hermes') : path.join(home, '.hermes'));
    const bin = which('hermes');
    const configFile = path.join(hermesHome, 'config.yaml');
    const envFile = path.join(hermesHome, '.env');
    const authFile = path.join(hermesHome, 'auth.json');
    const config = parseYamlLite(readText(configFile)) || {};
    const envVars = parseDotEnv(readText(envFile));
    const auth = readJson(authFile) || {};
    const modelCfg = config.model && typeof config.model === 'object' ? config.model : {};
    const providersCfg = config.providers && typeof config.providers === 'object' ? config.providers : {};
    const providers = [];
    for (const [pid, p] of Object.entries(providersCfg)) {
      if (!p || typeof p !== 'object') continue;
      const baseUrl = String(p.base_url || p.baseUrl || '').trim();
      if (!baseUrl) continue;
      const model = String(p.model || '');
      const models = p.models && typeof p.models === 'object' ? Object.keys(p.models) : (model ? [model] : []);
      let key = String(p.api_key || p.apiKey || '').trim();
      if (!key && p.key_env) key = String(envVars[p.key_env] || env[p.key_env] || '');
      if (!key) {
        const prefix = 'HERMES_PROVIDER_' + pid.toUpperCase().replace(/[^A-Z0-9]/g, '_') + '_';
        const envName = Object.keys(envVars).find(k => k.startsWith(prefix) && /API_KEY$/.test(k));
        if (envName) key = envVars[envName];
      }
      if (!key) {
        const envName = pid.toUpperCase().replace(/[^A-Z0-9]/g, '_') + '_API_KEY';
        key = String(envVars[envName] || env[envName] || '');
      }
      providers.push({
        id: pid, name: 'Hermes · ' + (p.name || pid), baseUrl, type: 'openai', model, models: models.slice(0, 80),
        hasKey: !!key, keySource: key ? 'Hermes config/.env' : '', importable: !!key || isLocalUrl(baseUrl), key,
      });
    }
    for (const [name, value] of Object.entries(envVars)) {
      if (!value) continue;
      const preset = ENV_KEY_MAP[name];
      if (!preset || !PROVIDER_MAP[preset]) continue;
      const p = PROVIDER_MAP[preset];
      if (providers.some(x => normUrl(x.baseUrl) === normUrl(p.baseUrl))) continue;
      providers.push({ id: preset, name: p.name, baseUrl: p.baseUrl, type: p.type, model: '', models: [], hasKey: true, keySource: 'Hermes .env ' + name, importable: true, key: value });
    }
    const uniq = uniqBy(providers, p => normUrl(p.baseUrl));
    const authProviders = Array.isArray(auth.providers) ? auth.providers : [];
    const configPaths = [configFile, envFile, authFile].filter(exists);
    const installed = !!(bin || configPaths.length);
    const modelDefault = String(modelCfg.default || '');
    const providerName = String(modelCfg.provider || '');
    return {
      id: 'hermes', name: 'Hermes',
      installed,
      binary: bin ? { path: bin } : null,
      configPaths,
      plan: {
        label: [providerName, modelDefault].filter(Boolean).join(' · ') || (installed ? 'Installed' : ''),
        loggedIn: authProviders.length > 0 || uniq.some(p => p.hasKey),
        provider: providerName,
        model: modelDefault,
        baseUrl: String(modelCfg.base_url || ''),
        authProviders,
        envKeys: Object.keys(envVars),
      },
      providers: uniq,
      importable: uniq.some(p => p.importable),
      notes: authProviders.length && !uniq.some(p => p.hasKey) ? ['oauth_only'] : [],
    };
  }

  function detectAntigravity() {
    const bin = which('agy') || which('antigravity');
    const geminiDir = path.join(home, '.gemini');
    const desktopDir = path.join(geminiDir, 'antigravity');
    const cliDir = path.join(geminiDir, 'antigravity-cli');
    const oauthFile = path.join(geminiDir, 'oauth_creds.json');
    const accountsFile = path.join(geminiDir, 'google_accounts.json');
    const cliToken = path.join(cliDir, 'antigravity-oauth-token');
    const cliSettings = path.join(cliDir, 'settings.json');
    const configFile = path.join(geminiDir, 'config', 'config.json');
    const stateFile = path.join(desktopDir, 'antigravity_state.pbtxt');
    const oauth = readJson(oauthFile) || {};
    const accounts = readJson(accountsFile) || {};
    const settings = readJson(cliSettings) || {};
    const loggedIn = !!(exists(cliToken) || (oauth && (oauth.access_token || oauth.refresh_token)) || Object.keys(accounts).length);
    let email = '';
    if (typeof accounts.email === 'string') email = accounts.email;
    else if (typeof accounts.active === 'string') email = accounts.active;
    else if (Array.isArray(accounts.accounts) && accounts.accounts[0]) email = typeof accounts.accounts[0] === 'string' ? accounts.accounts[0] : (accounts.accounts[0].email || '');
    const stateText = readText(stateFile);
    const modelMatch = stateText.match(/last_selected_agent_model:\s*(\S+)/);
    const rawModel = String(settings.modelProvider || settings.model || (modelMatch ? modelMatch[1] : '') || '');
    const model = /^MODEL_PLACEHOLDER/i.test(rawModel) ? '' : rawModel;
    const apiKey = env.GEMINI_API_KEY || env.GOOGLE_API_KEY || '';
    const providers = [];
    if (apiKey) {
      providers.push({ id: 'gemini', name: 'Google Gemini', baseUrl: PROVIDER_MAP.gemini.baseUrl, type: 'gemini', model: '', models: [], hasKey: true, keySource: 'env GEMINI_API_KEY', importable: true, key: apiKey });
    }
    const configPaths = [desktopDir, cliDir, oauthFile, accountsFile, cliToken, cliSettings, configFile].filter(exists);
    const installed = !!(bin || configPaths.length);
    return {
      id: 'antigravity', name: 'Antigravity',
      installed,
      binary: bin ? { path: bin } : null,
      configPaths,
      plan: { label: loggedIn ? 'Google account' : (installed ? 'Installed' : ''), loggedIn, email, model },
      providers,
      importable: providers.some(p => p.importable),
      notes: loggedIn && !apiKey ? ['oauth_only'] : [],
    };
  }

  /* ==================== local models ==================== */

  function scanDiskModels() {
    const out = [];
    const push = (source, name, file) => { if (out.length < 120 && name) out.push({ source, name, path: file || '' }); };
    // Ollama manifests
    const ollamaModelsDir = env.OLLAMA_MODELS || path.join(home, '.ollama', 'models');
    const manifestsDir = path.join(ollamaModelsDir, 'manifests');
    const walkManifests = (dir, rel) => {
      let entries;
      try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
      for (const e of entries) {
        if (out.length >= 120) return;
        if (e.isDirectory()) walkManifests(path.join(dir, e.name), rel ? rel + '/' + e.name : e.name);
        else {
          const parts = (rel ? rel + '/' : '') + e.name;
          const seg = parts.split('/').filter(Boolean);
          if (seg.length >= 3) {
            const tag = seg[seg.length - 1];
            const name = seg[seg.length - 2];
            const ns = seg[seg.length - 3];
            const id = (ns && ns !== 'library' ? ns + '/' : '') + name + ':' + tag;
            push('ollama', id, path.join(dir, e.name));
          }
        }
      }
    };
    if (exists(manifestsDir)) walkManifests(manifestsDir, '');
    // LM Studio models
    const lmDirs = [path.join(home, '.lmstudio', 'models'), path.join(home, '.cache', 'lm-studio', 'models')];
    const walkGguf = (dir, source, base, depth = 0) => {
      if (depth > 5 || out.length >= 120) return;
      let entries;
      try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
      for (const e of entries) {
        if (out.length >= 120) return;
        const full = path.join(dir, e.name);
        if (e.isDirectory()) walkGguf(full, source, base, depth + 1);
        else if (/\.gguf$/i.test(e.name)) {
          const rel = path.relative(base, full).replace(/\\/g, '/').replace(/\.gguf$/i, '');
          push(source, rel, full);
        }
      }
    };
    for (const d of lmDirs) if (exists(d)) walkGguf(d, 'lmstudio', d);
    // HuggingFace cache
    const hfHub = env.HF_HOME ? path.join(env.HF_HOME, 'hub') : path.join(xdgCache, 'huggingface', 'hub');
    try {
      if (exists(hfHub)) {
        for (const name of fs.readdirSync(hfHub)) {
          if (out.length >= 120) break;
          if (name.startsWith('models--')) push('huggingface', name.slice('models--'.length).replace(/--/g, '/'), path.join(hfHub, name));
        }
      }
    } catch { }
    // GPT4All
    const gptDirs = [path.join(home, '.local', 'share', 'nomic.ai', 'GPT4All'), isWin ? path.join(localAppData, 'nomic.ai', 'GPT4All') : null].filter(Boolean);
    for (const d of gptDirs) {
      if (!exists(d)) continue;
      try {
        for (const name of fs.readdirSync(d)) {
          if (/\.gguf$/i.test(name)) push('gpt4all', name.replace(/\.gguf$/i, ''), path.join(d, name));
        }
      } catch { }
    }
    return out;
  }

  async function scanLocal() {
    const servers = await Promise.all(localTargets.map(async (t) => {
      const base = String(t.baseUrl || '').replace(/\/+$/, '');
      const url = base + t.api;
      let running = false, models = [], error = '';
      try {
        const res = await fetch(url, { signal: AbortSignal.timeout(800), headers: { Accept: 'application/json' } });
        if (res.ok) {
          const j = await res.json();
          running = true;
          if (t.kind === 'ollama') {
            models = (j.models || []).map(m => ({
              id: m.name || m.model || '',
              size: m.size || 0,
              detail: [m.details && m.details.parameter_size, m.details && m.details.quantization_level].filter(Boolean).join(' '),
            })).filter(m => m.id);
          } else {
            models = (j.data || []).map(m => ({ id: m.id || m.name || '' })).filter(m => m.id);
          }
        }
      } catch (e) { error = String((e && e.cause && e.cause.code) || (e && e.name) || e); }
      return {
        id: t.id, name: t.name, kind: t.kind, baseUrl: base,
        providerBaseUrl: t.providerBaseUrl || (base + '/v1'),
        running, models: models.slice(0, 100), error: running ? '' : (error || 'offline'),
      };
    }));
    return { servers, diskModels: scanDiskModels() };
  }

  /* ==================== public API ==================== */

  function sanitizeAgent(a) {
    return {
      id: a.id, name: a.name, installed: a.installed, binary: a.binary, configPaths: a.configPaths,
      plan: a.plan, importable: a.importable, notes: a.notes,
      providers: (a.providers || []).map(p => ({
        id: p.id, name: p.name, baseUrl: p.baseUrl, type: p.type, model: p.model || '',
        models: p.models || [], hasKey: !!p.hasKey, keySource: p.keySource || '', importable: !!p.importable, free: !!p.free,
      })),
    };
  }

  async function detectAll() {
    const [opencode, local] = await Promise.all([detectOpencode(), scanLocal()]);
    const agents = [detectClaude(), detectCodex(), detectCline(), opencode, detectDsh(), detectHermes(), detectAntigravity()];
    return { agents, local };
  }

  async function scan({ refresh = false } = {}) {
    if (!refresh && cache.data && Date.now() - cache.at < 8000) return cache.data;
    const { agents, local } = await detectAll();
    const data = {
      supported: true,
      platform, home,
      scannedAt: new Date().toISOString(),
      agents: agents.map(sanitizeAgent),
      local,
    };
    cache = { at: Date.now(), data };
    return data;
  }

  async function importAgent(agentId) {
    const id = String(agentId || '').toLowerCase();
    if (id === 'opencode-free') {
      const models = await fetchZenModels({ freeOnly: true, refresh: true });
      const key = getOpencodeZenKey();
      return {
        ok: true, agent: id,
        providers: [{
          name: 'opencode Zen (free)', preset: 'opencode', type: 'openai', baseUrl: zenBase,
          keys: [{ value: key, label: key === 'public' ? 'opencode public' : 'opencode' }],
          models, notes: 'Free models from opencode Zen',
        }],
        skipped: [], notes: ['free_limit_note'],
      };
    }
    const { agents } = await detectAll();
    const agent = agents.find(a => a.id === id);
    if (!agent) return { ok: true, agent: id, providers: [], skipped: ['unknown_agent'], notes: [] };
    const providers = [];
    const skipped = [];
    for (const p of agent.providers || []) {
      if (!p.importable) { skipped.push(p.name + ' (no key)'); continue; }
      let models = p.models || [];
      if (id === 'opencode' && p.id === 'opencode') {
        models = await fetchZenModels({ freeOnly: false, refresh: true });
      }
      providers.push({
        name: p.name, preset: p.id, type: p.type || 'openai', baseUrl: p.baseUrl,
        keys: p.key ? [{ value: p.key, label: agent.name }] : [],
        models: [...new Set(models)].slice(0, 120),
        notes: 'Imported from ' + agent.name + (p.keySource ? ' (' + p.keySource + ')' : ''),
      });
    }
    return { ok: true, agent: id, providers, skipped, notes: agent.notes || [] };
  }

  async function localProvider(serverId, opts = {}) {
    const id = String(serverId || '').toLowerCase();
    const local = await scanLocal();
    const server = local.servers.find(s => s.id === id);
    if (!server) return null;
    let models = Array.isArray(opts.models) && opts.models.length ? opts.models.map(String) : server.models.map(m => m.id);
    if (!models.length) {
      const src = id === 'ollama' ? 'ollama' : id === 'lmstudio' ? 'lmstudio' : id === 'gpt4all' ? 'gpt4all' : '';
      if (src) models = local.diskModels.filter(m => m.source === src).map(m => m.name);
    }
    const key = id === 'ollama' ? 'ollama' : id === 'lmstudio' ? 'lmstudio' : 'local';
    return {
      name: server.name + ' (local)', preset: server.id, type: 'openai', baseUrl: server.providerBaseUrl,
      keys: [{ value: key, label: 'local' }],
      models: [...new Set(models)].slice(0, 200),
      notes: 'Detected local server (' + server.baseUrl + ')',
    };
  }

  return {
    scan, importAgent, localProvider, localTargets,
    fetchZenModels, getOpencodeZenKey,
    _internal: { detectAll, detectClaude, detectCodex, detectCline, detectOpencode, detectDsh, detectHermes, detectAntigravity, scanLocal, scanDiskModels },
  };
}

module.exports = {
  createAgentScanner, parseYamlLite, parseDotEnv, decodeJwtPayload, claudePlanLabel, codexPlanLabel,
  defaultLocalTargets, PROVIDER_MAP, ENV_KEY_MAP, STATIC_ZEN_FREE,
};
