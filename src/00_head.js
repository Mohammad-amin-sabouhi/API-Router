/* ================================================================
   API Router — LLM API Gateway for Cloudflare Workers
   ----------------------------------------------------------------
   One-file deploy via Cloudflare dashboard (no terminal needed).
   Requires a single D1 database binding named `DB`.

   Features:
   - Public site (playground / docs / tools / models / status) at `/`
   - Admin panel at `/admin` (also reachable via `/#Admin`)
   - OpenAI-compatible unified API (/v1/*), Anthropic (/v1/messages),
     Gemini native (/v1beta/models/{m}:generateContent) + path prefixes
   - Multi-provider channels (OpenAI / Anthropic / Gemini / Groq /
     DeepSeek / OpenRouter / Mistral / xAI / Together / custom …)
   - Cloudflare Workers AI (binding `AI`) + keyless free models
     (Pollinations) — auto-provisioned on first run
   - Smart auto-switching to the best provider & key (latency +
     failure history scoring), weighted load balancing, failover,
     cooldowns, circuit breaker, auto health checks
   - Model intelligence (v2.1): every request is analyzed and instantly
     matched to a capable model — images in chat → vision model, audio
     parts → audio model, web-search tools → search model, embedding
     calls → embedding model — with in-memory capability detection
     and automatic model swapping (<1ms routing decision)
   - Full model taxonomy: chat / vision / reasoning / coding /
     web-search / speech-to-text / text-to-speech / voice chat /
     embeddings / rerank / image-gen / video / moderation
   - Fast-path architecture: in-memory RPM limiter, cached routing
     indexes, parallel health sweeps, raw passthrough bodies
   - Per-key health testing ("تست گیرنده") + test-all sweep
   - Import providers/keys from ApiPad exports (JSON v2/v1 + .env)
   - Public playground: chat with free models without any API key
   - Multi-key rotation, virtual API keys with quotas (USD / tokens /
     requests), expiry, model restrictions, RPM rate limits
   - Usage analytics, per-model pricing, request logs (D1)
   - Admin panel (letterpress UI, fa/en, dark/light)
   - Node.js self-host build (server/PC, same engine, no deps)
   ================================================================ */

const APP_NAME = 'API Router';
const APP_VERSION = '3.3.0';
