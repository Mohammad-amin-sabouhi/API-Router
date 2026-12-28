/* ============ provider presets (panel-side) ============
   No per-provider icons — every preset uses the generic letterpress
   mark (mark() falls back to the custom glyph). */
const PRESETS = {
  /* --- major clouds --- */
  openai:     { name: 'OpenAI',          baseUrl: 'https://api.openai.com/v1',                       type: 'openai',    color: '#10a37f', docs: 'platform.openai.com' },
  anthropic:  { name: 'Anthropic',       baseUrl: 'https://api.anthropic.com',                       type: 'anthropic', color: '#d97757', docs: 'docs.anthropic.com' },
  gemini:     { name: 'Google Gemini',   baseUrl: 'https://generativelanguage.googleapis.com/v1beta', type: 'gemini',    color: '#4285f4', docs: 'ai.google.dev' },
  openrouter: { name: 'OpenRouter',      baseUrl: 'https://openrouter.ai/api',                       type: 'openai',    color: '#8b5cf6', docs: 'openrouter.ai' },
  groq:       { name: 'Groq',            baseUrl: 'https://api.groq.com/openai',                      type: 'openai',    color: '#f55036', docs: 'console.groq.com' },
  deepseek:   { name: 'DeepSeek',        baseUrl: 'https://api.deepseek.com/v1',                     type: 'openai',    color: '#4d6bfe', docs: 'deepseek.com' },
  mistral:    { name: 'Mistral',        baseUrl: 'https://api.mistral.ai/v1',                       type: 'openai',    color: '#fa520f', docs: 'mistral.ai' },
  xai:        { name: 'xAI (Grok)',      baseUrl: 'https://api.x.ai/v1',                             type: 'openai',    color: '#e2b714', docs: 'x.ai' },
  together:   { name: 'Together',        baseUrl: 'https://api.together.xyz/v1',                     type: 'openai',    color: '#0f6fff', docs: 'together.ai' },
  perplexity: { name: 'Perplexity',      baseUrl: 'https://api.perplexity.ai',                       type: 'openai',    color: '#20808d', docs: 'perplexity.ai' },
  cohere:     { name: 'Cohere',          baseUrl: 'https://api.cohere.com/compatibility',            type: 'openai',    color: '#39594d', docs: 'cohere.com' },
  /* --- fast / GPU clouds --- */
  cerebras:   { name: 'Cerebras',        baseUrl: 'https://api.cerebras.ai/v1',                      type: 'openai',    color: '#f97316', docs: 'cloud.cerebras.ai' },
  fireworks:  { name: 'Fireworks',       baseUrl: 'https://api.fireworks.ai/inference/v1',           type: 'openai',    color: '#ef4444', docs: 'fireworks.ai' },
  sambanova:  { name: 'SambaNova',       baseUrl: 'https://api.sambanova.ai/v1',                     type: 'openai',    color: '#22c55e', docs: 'cloud.sambanova.ai' },
  hyperbolic: { name: 'Hyperbolic',      baseUrl: 'https://api.hyperbolic.xyz/v1',                  type: 'openai',    color: '#a16207', docs: 'hyperbolic.xyz' },
  novita:     { name: 'Novita',          baseUrl: 'https://api.novita.ai/v3/openai',                 type: 'openai',    color: '#14b8a6', docs: 'novita.ai' },
  deepinfra:  { name: 'DeepInfra',       baseUrl: 'https://api.deepinfra.com/v1/openai',             type: 'openai',    color: '#6366f1', docs: 'deepinfra.com' },
  nvidia:     { name: 'NVIDIA NIM',      baseUrl: 'https://integrate.api.nvidia.com/v1',            type: 'openai',    color: '#76b900', docs: 'build.nvidia.com' },
  lepton:     { name: 'Lepton AI',       baseUrl: 'https://api.lepton.run/v1',                       type: 'openai',    color: '#f43f5e', docs: 'lepton.ai' },
  baseten:    { name: 'Baseten',         baseUrl: 'https://api.baseten.co/v1',                      type: 'openai',    color: '#dc2626', docs: 'baseten.co' },
  /* --- Chinese / international East --- */
  siliconflow:{ name: 'SiliconFlow',     baseUrl: 'https://api.siliconflow.cn/v1',                   type: 'openai',    color: '#3b82f6', docs: 'siliconflow.cn' },
  dashscope:  { name: 'Alibaba DashScope', baseUrl: 'https://dashscope-intl.aliyuncs.com/compatible-mode/v1', type: 'openai', color: '#f59e0b', docs: 'alibabacloud.com' },
  glm:        { name: 'Z.ai GLM',        baseUrl: 'https://api.z.ai/api/paas/v4',                   type: 'openai',    color: '#8b5cf6', docs: 'z.ai' },
  minimax:    { name: 'MiniMax',         baseUrl: 'https://api.minimax.io/v1',                      type: 'openai',    color: '#e11d48', docs: 'minimax.io' },
  moonshot:   { name: 'Moonshot (Kimi)', baseUrl: 'https://api.moonshot.ai/v1',                     type: 'openai',    color: '#0ea5e9', docs: 'moonshot.ai' },
  yi:         { name: 'Lingyi (01.AI)',  baseUrl: 'https://api.lingyiwanwu.com/v1',                 type: 'openai',    color: '#10b981', docs: 'lingyiwanwu.com' },
  ppio:       { name: 'PPIO',             baseUrl: 'https://api.ppinfra.com/v3/openai',              type: 'openai',    color: '#f59e0b', docs: 'ppinfra.com' },
  modelscope: { name: 'ModelScope',      baseUrl: 'https://api-inference.modelscope.cn/v1',        type: 'openai',    color: '#a855f7', docs: 'modelscope.cn' },
  /* --- aggregators / community --- */
  huggingface:{ name: 'Hugging Face',    baseUrl: 'https://router.huggingface.co/v1',               type: 'openai',    color: '#fbbf24', docs: 'huggingface.co' },
  chutes:     { name: 'Chutes',          baseUrl: 'https://api.chutes.ai/v1',                       type: 'openai',    color: '#7c3aed', docs: 'chutes.ai' },
  arliai:     { name: 'ArliAI',           baseUrl: 'https://api.arliai.com/v1',                      type: 'openai',    color: '#0891b2', docs: 'arliai.com' },
  targon:     { name: 'Targon',           baseUrl: 'https://api.targon.com/v1',                     type: 'openai',    color: '#65a30d', docs: 'targon.com' },
  abacus:     { name: 'Abacus AI',       baseUrl: 'https://router.abacus.ai/v1',                    type: 'openai',    color: '#e879f9', docs: 'abacus.ai' },
  infermatic: { name: 'Infermatic',       baseUrl: 'https://api.infermatic.ai/v1',                  type: 'openai',    color: '#f59e0b', docs: 'infermatic.ai' },
  ainet:      { name: 'AI.NET',          baseUrl: 'https://inference.api.ai.net/v1',               type: 'openai',    color: '#38bdf8', docs: 'ai.net' },
  atlantis:   { name: 'Atlantis',        baseUrl: 'https://api.atlantis.cloud/v1',                 type: 'openai',    color: '#0ea5e9', docs: 'atlantis.cloud' },
  mammuth:    { name: 'Mammuth',         baseUrl: 'https://api.mammuth.ai/v1',                      type: 'openai',    color: '#f472b6', docs: 'mammuth.ai' },
  deltav:     { name: 'DeltaV',          baseUrl: 'https://api.deltav.ai/v1',                       type: 'openai',    color: '#22d3ee', docs: 'deltav.ai' },
  liquid:     { name: 'Liquid AI',       baseUrl: 'https://api.liquid.ai/v1',                       type: 'openai',    color: '#0284c7', docs: 'liquid.ai' },
  ovh:        { name: 'OVH AI Endpoints', baseUrl: 'https://oai.endpoints.ai.cloud.ovh.net/v1',      type: 'openai',    color: '#3b82f6', docs: 'endpoints.ai.cloud.ovh.net' },
  /* --- special --- */
  pollinations:{ name: 'Pollinations (رایگان، بدون کلید)', baseUrl: 'https://text.pollinations.ai/openai', type: 'openai', color: '#34d399', docs: 'pollinations.ai', free: true },
  cfworkers:  { name: 'Cloudflare Workers AI', baseUrl: 'https://workers.ai',                      type: 'workers',   color: '#f6821f', docs: 'developers.cloudflare.com/workers-ai', free: true },
  cfapi:      { name: 'Cloudflare Workers AI (REST / چند اکانت)', baseUrl: 'https://api.cloudflare.com/client/v4', type: 'cfapi', color: '#f6821f', docs: 'developers.cloudflare.com/workers-ai/configuration/open-ai-compatibility', free: true },
  github:     { name: 'GitHub Models',   baseUrl: 'https://models.github.ai/inference',           type: 'openai',    color: '#6e40c9', docs: 'docs.github.com/github-models' },
  nebius:     { name: 'Nebius AI Studio', baseUrl: 'https://api.studio.nebius.ai/v1',             type: 'openai',    color: '#22c55e', docs: 'studio.nebius.ai' },
  scaleway:   { name: 'Scaleway AI',     baseUrl: 'https://api.scaleway.ai/v1',                   type: 'openai',    color: '#8b5cf6', docs: 'scaleway.com/en/product/ai' },
  lambda:     { name: 'Lambda Labs',     baseUrl: 'https://api.lambdalabs.com/v1',                type: 'openai',    color: '#7c3aed', docs: 'lambdalabs.com' },
  featherless:{ name: 'Featherless AI',  baseUrl: 'https://api.featherless.ai/v1',                type: 'openai',    color: '#f97316', docs: 'featherless.ai' },
  kluster:    { name: 'Kluster AI',      baseUrl: 'https://api.kluster.ai/v1',                    type: 'openai',    color: '#0ea5e9', docs: 'kluster.ai' },
  avalai:     { name: 'AvalAI',          baseUrl: 'https://api.avalai.ir/v1',                       type: 'openai',    color: '#0ea5e9', docs: 'avalai.ir' },
  opencode:   { name: 'opencode Zen (رایگان)', baseUrl: 'https://opencode.ai/zen/v1',               type: 'openai',    color: '#f97316', docs: 'opencode.ai/docs/zen', free: true },
  llamaapi:    { name: 'Llama API',      baseUrl: 'https://api.llama-api.com/v1',                  type: 'openai',    color: '#0866ff', docs: 'llama-api.com' },
  recraft:     { name: 'Recraft (تصویر)', baseUrl: 'https://external.api.recraft.ai/v1',            type: 'openai',    color: '#e11d48', docs: 'recraft.ai' },
  ollama:     { name: 'Ollama (محلی)',   baseUrl: 'http://localhost:11434/v1',                      type: 'openai',    color: '#a3a3a3', docs: 'ollama.com' },
  lmstudio:   { name: 'LM Studio (محلی)', baseUrl: 'http://localhost:1234/v1',                     type: 'openai',    color: '#94a3b8', docs: 'lmstudio.ai' },
  custom:     { name: 'سفارشی',          baseUrl: '',                                                type: 'openai',    color: '#6d5cff', docs: '' },
};

function guessPreset(baseUrl) {
  try {
    const h = new URL(baseUrl).hostname;
    for (const [id, p] of Object.entries(PRESETS)) {
      if (id === 'custom') continue;
      if (id === 'xai' && h.includes('api.x.ai')) return id;
      else if (id === 'gemini' && h.includes('generativelanguage')) return id;
      else if (id === 'glm' && (h.includes('bigmodel') || h.includes('z.ai'))) return id;
      else if (id === 'pollinations' && h.includes('pollinations')) return id;
      else if (id === 'cfworkers' && h.includes('workers.ai')) return id;
      else if (id !== 'xai' && id !== 'gemini' && h.includes(id)) return id;
    }
  } catch {}
  return 'custom';
}
const ACCENTS = ['#6d5cff', '#10a37f', '#d97757', '#4285f4', '#f55036', '#fa520f', '#e2b714', '#0f6fff', '#8b5cf6', '#20808d'];
