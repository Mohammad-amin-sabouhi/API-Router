/* ============ pricing & token estimation ============
   Prices are USD per 1M tokens (input / output) — approximate
   public list prices, provided as EDITABLE defaults. Admin can
   override any model from Settings → Pricing. */

const DEFAULT_PRICING = {
  /* OpenAI */
  'gpt-4o': { in: 2.5, out: 10 },
  'gpt-4o-mini': { in: 0.15, out: 0.6 },
  'gpt-4.1': { in: 2.0, out: 8.0 },
  'gpt-4.1-mini': { in: 0.4, out: 1.6 },
  'gpt-4.1-nano': { in: 0.1, out: 0.4 },
  'gpt-4-turbo': { in: 10, out: 30 },
  'gpt-4': { in: 30, out: 60 },
  'gpt-3.5-turbo': { in: 0.5, out: 1.5 },
  'o1': { in: 15, out: 60 },
  'o1-mini': { in: 1.1, out: 4.4 },
  'o3': { in: 2, out: 8 },
  'o3-mini': { in: 1.1, out: 4.4 },
  'o4-mini': { in: 1.1, out: 4.4 },
  'gpt-5': { in: 1.25, out: 10 },
  'gpt-5-mini': { in: 0.25, out: 2 },
  'gpt-5-nano': { in: 0.05, out: 0.4 },
  'text-embedding-3-small': { in: 0.02, out: 0 },
  'text-embedding-3-large': { in: 0.13, out: 0 },
  'text-embedding-ada-002': { in: 0.1, out: 0 },
  /* Anthropic */
  'claude-opus-4-1': { in: 15, out: 75 },
  'claude-opus-4': { in: 15, out: 75 },
  'claude-sonnet-4-5': { in: 3, out: 15 },
  'claude-sonnet-4': { in: 3, out: 15 },
  'claude-haiku-4-5': { in: 1, out: 5 },
  'claude-3-7-sonnet': { in: 3, out: 15 },
  'claude-3-5-sonnet': { in: 3, out: 15 },
  'claude-3-5-haiku': { in: 0.8, out: 4 },
  'claude-3-opus': { in: 15, out: 75 },
  'claude-3-haiku': { in: 0.25, out: 1.25 },
  /* Google Gemini */
  'gemini-2.5-pro': { in: 1.25, out: 10 },
  'gemini-2.5-flash': { in: 0.3, out: 2.5 },
  'gemini-2.5-flash-lite': { in: 0.1, out: 0.4 },
  'gemini-2.0-flash': { in: 0.1, out: 0.4 },
  'gemini-2.0-flash-lite': { in: 0.075, out: 0.3 },
  'gemini-1.5-pro': { in: 1.25, out: 5 },
  'gemini-1.5-flash': { in: 0.075, out: 0.3 },
  'text-embedding-004': { in: 0, out: 0 },
  /* DeepSeek */
  'deepseek-chat': { in: 0.27, out: 1.1 },
  'deepseek-reasoner': { in: 0.55, out: 2.19 },
  /* Groq */
  'llama-3.3-70b-versatile': { in: 0.59, out: 0.79 },
  'llama-3.1-8b-instant': { in: 0.05, out: 0.08 },
  /* Mistral */
  'mistral-large-latest': { in: 2, out: 6 },
  'mistral-small-latest': { in: 0.2, out: 0.6 },
  'open-mistral-nemo': { in: 0.15, out: 0.15 },
  /* xAI */
  'grok-4': { in: 3, out: 15 },
  'grok-3': { in: 3, out: 15 },
  'grok-3-mini': { in: 0.3, out: 0.5 },
  'grok-2': { in: 2, out: 10 },
};

async function getPricingOverrides(env) {
  return getSettingJson(env, 'pricing_overrides', {});
}
async function savePricingOverrides(env, obj) {
  await setSettingJson(env, 'pricing_overrides', obj || {});
}

function lookupPrice(model, overrides) {
  const m = String(model || '').toLowerCase();
  if (m && overrides && overrides[m] != null) return overrides[m];
  if (m && DEFAULT_PRICING[m] != null) return DEFAULT_PRICING[m];
  /* family fallback: longest table key that the model starts with */
  const keys = Object.keys({ ...(overrides || {}), ...DEFAULT_PRICING }).sort((a, b) => b.length - a.length);
  for (const k of keys) {
    if (m === k || m.startsWith(k + '-') || m.startsWith(k + ':')) {
      return (overrides && overrides[k]) || DEFAULT_PRICING[k];
    }
  }
  return null;
}
function computeCost(model, inTok, outTok, overrides) {
  const p = lookupPrice(model, overrides);
  if (!p) return 0;
  const c = ((inTok || 0) * (p.in || 0) + (outTok || 0) * (p.out || 0)) / 1e6;
  return fmtCost(c);
}
/* rough estimate when upstream reports no usage */
function estimateTokens(str) {
  if (!str) return 0;
  return Math.max(1, Math.ceil(String(str).length / 4));
}
function estimateRequestTokens(messages) {
  try {
    return estimateTokens(JSON.stringify(messages || ''));
  } catch { return 0; }
}
