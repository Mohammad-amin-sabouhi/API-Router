/* ================================================================
   Model intelligence — capability detection, categorization and
   smart request analysis
   ----------------------------------------------------------------
   - detectModelCaps(name)  → capability list for any model id
   - categorizeModel(name)  → { caps, primary } grouping category
   - analyzeChatBody(body)  → what the request actually needs
     (vision / audio / web-search / tools …)
   - smartSwapModel(...)    → pick the best replacement model when the
     requested one cannot serve what the request needs. This is what
     makes the router "understand" requests: a chat that suddenly
     carries images, an audio part or a web-search tool is re-routed
     in-memory (a fraction of a millisecond) to a model that supports
     it — no extra network round-trip is added to the hot path.
   ================================================================ */

/* ---------- capability & category registry ----------
   Order matters: exclusive categories are detected first and stop
   further matching (an embedding model is not also a chat model). */
const MODEL_CAPS = {
  chat:      { fa: 'گفتگو و چت',        en: 'Chat' },
  vision:    { fa: 'بینایی (تصویر)',     en: 'Vision' },
  reasoning: { fa: 'استدلال',            en: 'Reasoning' },
  code:      { fa: 'کدنویسی',           en: 'Coding' },
  websearch: { fa: 'جستجوی وب',          en: 'Web search' },
  stt:       { fa: 'گفتار به متن',       en: 'Speech to text' },
  tts:       { fa: 'متن به گفتار',       en: 'Text to speech' },
  audiochat: { fa: 'گفتگوی صوتی',       en: 'Voice chat' },
  embed:     { fa: 'برداری (Embedding)', en: 'Embeddings' },
  rerank:    { fa: 'رتبه‌بندی مجدد',     en: 'Rerank' },
  imagegen:  { fa: 'تولید تصویر',        en: 'Image generation' },
  video:     { fa: 'تولید ویدئو',       en: 'Video generation' },
  moderation:{ fa: 'ایمنی محتوا',        en: 'Moderation' },
};
const CAP_ORDER = ['stt', 'tts', 'imagegen', 'video', 'embed', 'rerank', 'moderation',
  'audiochat', 'websearch', 'code', 'reasoning', 'vision', 'chat'];

/* ---------- detection rules (lowercase model-id matching) ---------- */
const EXCLUSIVE_RULES = [
  ['embed', /embed|(^|[^a-z])bge([^a-z]|$)|gte-|(^|[^a-z])e5([^a-z]|$)|voyage|jina-embed|nomic-embed|sfr-|(^|[^a-z])bert([^a-z]|$)|colbert/],
  ['rerank', /rerank/],
  ['moderation', /moderation|llama-guard|llamaguard|shield(-|_|$)|guardrails?/],
  ['imagegen', /dall-e|dalle|imagen|flux|stable-diffusion|stable_diffusion|sdxl|(^|[^a-z])sd3|seedream|ideogram|recraft|kandinsky|midjourney|gpt-image|wanx|irag|playground-v|photon/],
  ['video', /sora|veo-|(^|[^a-z])kling([^a-z]|$)|hailuo|wan-?2|(^|[^a-z])wanx?r?[^a-z]*video|cogvideo|video-|-video$|seedance|anim-?diff|ltx-video|hunyuan-video/],
  ['stt', /whisper|transcri|speech-?to-?text|(^|[^a-z])stt([^a-z]|$)|canary|parakeet|seamless-|voxtail|scribe/],
  ['tts', /(^|[^a-z])tts([^a-z]|$)|(^|[^a-z])tts-|-tts$|eleven|xtts|(^|[^a-z])bark([^a-z]|$)|speech-0|speech-1|speech-2|minimax-speech|kokoro|piper/],
];
const ADDITIVE_RULES = [
  ['websearch', /search|sonar|online|grounding|deep-research|research/],
  ['reasoning', /(^|[^a-z0-9])(o1|o3|o4)([^a-z0-9]|$)|r1$|r1-|-r1|qwq|thinking|reason|magistral|reflect/],
  ['code', /codestral|devstral|starcoder|codegemma|codellama|coder|code-|-code|codeium|swe-/],
  ['vision', /vision|-vl$|-vl-|(^|[^a-z])vl([^a-z]|$)|llava|pixtral|moondream|idefics|intern-?vl|cogvlm|minicpm-?v|glm-4v|gpt-4o|gpt-4\.1|gpt-4-turbo|gpt-5|gpt-oss|claude-3|claude-4|claude-sonnet|claude-opus|claude-haiku|gemini|grok-4|grok-2-vision|qwen[^ ]*vl|gemma-3|gemma-3n|llama-3\.2-vision|llama-4|granite-vision|granite-3|step-1v|step-3|ernie.*vl|doubao-seed|seed-1\.6|mistral-small-3[._]1/],
  ['audiochat', /audio-preview|audio-|-voice$|glm-4-voice|moshi|realtime|gpt-realtime|omni/],
];

/* caps for a model id — cached in-memory (hot path) */
const _capsCache = new Map();
function detectModelCaps(name) {
  const id = String(name || '').toLowerCase();
  if (!id) return ['chat'];
  const hit = _capsCache.get(id);
  if (hit) return hit;
  let caps = null;
  for (const [cap, re] of EXCLUSIVE_RULES) {
    if (re.test(id)) { caps = [cap]; break; }
  }
  if (!caps) {
    caps = ['chat'];
    for (const [cap, re] of ADDITIVE_RULES) if (re.test(id)) caps.push(cap);
    /* frontier reasoning models accept images too */
    if (caps.includes('reasoning') && /(^|[^a-z0-9])(o1|o3|o4)([^a-z0-9]|$)/.test(id) && !/-mini/.test(id)) {
      if (!caps.includes('vision')) caps.push('vision');
    }
  }
  if (_capsCache.size > 4000) _capsCache.clear();
  _capsCache.set(id, caps);
  return caps;
}

/* vision-specialized ids (llava, -vl, vision…) group under بینایی;
   general assistants (gpt-4o, claude, gemini …) stay گفتگو with a badge */
const VISION_PRIMARY_RE = /vision|-vl$|-vl-|(^|[^a-z])vl([^a-z]|$)|llava|pixtral|moondream|idefics|intern-?vl|cogvlm|glm-4v|step-1v|minicpm-?v/;

/* primary grouping category for the catalog UI */
function categorizeModel(name) {
  const caps = detectModelCaps(name);
  const id = String(name || '').toLowerCase();
  for (const c of CAP_ORDER) {
    if (!caps.includes(c) || c === 'chat') continue;
    if (c === 'vision') return VISION_PRIMARY_RE.test(id) ? { caps, primary: 'vision' } : { caps, primary: 'chat' };
    return { caps, primary: c };
  }
  return { caps, primary: 'chat' };
}

/* ---------- request analysis ----------
   Reads an already-parsed chat body (openai / anthropic / gemini
   ingest format) and derives the capabilities it actually needs. */
function analyzeChatBody(body, ingest) {
  const out = { needs: [], signals: [], stream: false };
  if (!body || typeof body !== 'object') return out;
  out.stream = !!body.stream;

  const pushNeed = cap => { if (!out.needs.includes(cap)) { out.needs.push(cap); out.signals.push(cap); } };

  /* --- web search intent (the "mid-work" detector) --- */
  const tools = Array.isArray(body.tools) ? body.tools : null;
  if (body.web_search_options || body.google_search_options || body.search_parameters) pushNeed('websearch');
  if (tools) {
    for (const t of tools) {
      if (!t || typeof t !== 'object') continue;
      const type = String(t.type || '').toLowerCase();
      const fn = t.function && t.function.name ? String(t.function.name).toLowerCase() : '';
      if (type.startsWith('web_search') || type.includes('google_search') || type.includes('web_fetch') ||
          /web[-_]?search/.test(fn) || type.includes('search')) pushNeed('websearch');
      /* gemini native tool shape: { google_search: {} } / { web_search: {} } */
      for (const k of Object.keys(t)) {
        if (/^(google|web)[-_]?search$/i.test(k) || /search/.test(k) && typeof t[k] === 'object' && !t.function) pushNeed('websearch');
      }
    }
  }

  /* --- multimodal parts inside messages (openai / anthropic / gemini) --- */
  const messages = Array.isArray(body.messages) ? body.messages : (Array.isArray(body.contents) ? body.contents : []);
  for (const m of messages) {
    if (!m || typeof m !== 'object') continue;
    if (ingest === 'anthropic' && Array.isArray(m.content)) {
      for (const part of m.content) {
        if (!part || typeof part !== 'object') continue;
        const pt = String(part.type || '').toLowerCase();
        if (pt === 'image' || pt.includes('image')) pushNeed('vision');
        if (pt === 'audio' || pt.startsWith('input_audio')) pushNeed('audiochat');
      }
    } else if (Array.isArray(m.content) || Array.isArray(m.parts)) {
      const parts = Array.isArray(m.parts) ? m.parts : m.content; /* gemini uses .parts */
      for (const part of parts) {
        if (!part || typeof part !== 'object') continue;
        const keys = Object.keys(part);
        if (keys.includes('inline_data') || keys.includes('inlineData') || keys.includes('file_data') || keys.includes('fileData')) {
          const blob = part.inline_data || part.inlineData || part.file_data || part.fileData || {};
          const mt = String(blob.mime_type || blob.mimeType || '').toLowerCase();
          if (mt.startsWith('image')) pushNeed('vision');
          if (mt.startsWith('audio')) pushNeed('audiochat');
          if (mt.startsWith('video')) pushNeed('vision');
        }
        const pt = String(part.type || '').toLowerCase();
        if (pt === 'image_url' || pt === 'input_image' || pt === 'image') pushNeed('vision');
        if (pt === 'input_audio' || pt === 'audio' || pt === 'input_video') pushNeed('audiochat');
        if (pt === 'file' || pt === 'file_data' || pt === 'input_file') pushNeed('vision');
      }
    }
  }

  /* --- requested output modalities (audio reply) --- */
  if (Array.isArray(body.modalities) && body.modalities.some(x => String(x).toLowerCase() === 'audio')) pushNeed('audiochat');
  if (body.modalities === 'audio' || body.audio) pushNeed('audiochat');

  /* --- model name itself asking for search --- */
  const model = String(body.model || '').toLowerCase();
  if (model && /search|sonar|online|research/.test(model) && !out.needs.includes('websearch')) pushNeed('websearch');

  return out;
}

/* capability required by a non-chat endpoint */
function capForEndpoint(kind) {
  switch (kind) {
    case 'embeddings': return 'embed';
    case 'transcriptions': case 'translations': return 'stt';
    case 'speech': return 'tts';
    case 'images': case 'images_edits': return 'imagegen';
    case 'videos': return 'video';
    case 'rerank': return 'rerank';
    case 'moderations': return 'moderation';
    default: return null;
  }
}

/* ---------- smart swap ----------
   Find the best replacement model that has ALL `needCaps`.
   Order: 1) models of the same provider that serves the requested
   model (keeps channel affinity), 2) global best by provider score.
   Candidates must respect the API key's allowed-model patterns. */
function smartSwapModel(providers, requestedModel, needCaps, apiKey) {
  if (!needCaps || !needCaps.length) return null;
  const hasAll = id => needCaps.every(c => detectModelCaps(id).includes(c));
  if (hasAll(String(requestedModel || ''))) return null; /* already fine */

  const servedBy = new Map(); /* providerId -> Set(models) */
  const allProviders = [];
  for (const p of providers || []) {
    if (!p || !p.enabled) continue;
    const activeKeys = (p.keys || []).filter(k => k.enabled !== false && k.value);
    if (!activeKeys.length) continue;
    const names = new Set([...(p.models || []), ...Object.keys(p.modelMapping || {})]);
    if (requestedModel && names.has(requestedModel)) servedBy.set(p.id, p);
    allProviders.push(p);
  }

  const allowed = apiKey && apiKey.allowedModels && apiKey.allowedModels.length ? apiKey.allowedModels : null;
  const okModel = id => !allowed || modelAllowed(allowed, id);
  /* candidate ranking: models specialized in the needed capability
     first (e.g. a -vl model for vision), then the longest id (flagship) */
  const rankCands = cands => cands.sort((a, b) => {
    const sa = needCaps.includes(categorizeModel(a).primary) ? 1 : 0;
    const sb = needCaps.includes(categorizeModel(b).primary) ? 1 : 0;
    if (sa !== sb) return sb - sa;
    return b.length - a.length;
  });

  /* 1) same-provider candidates (best score first) */
  const sameProv = [...servedBy.values()].sort((a, b) => providerScore(b) - providerScore(a));
  for (const p of sameProv) {
    const cands = rankCands([...(p.models || []), ...Object.keys(p.modelMapping || {})].filter(hasAll));
    for (const c of cands) if (okModel(c)) return { model: c, providerId: p.id };
  }
  /* 2) global candidates */
  const ranked = [...allProviders].sort((a, b) => providerScore(b) - providerScore(a));
  for (const p of ranked) {
    const cands = rankCands([...(p.models || []), ...Object.keys(p.modelMapping || {})].filter(hasAll));
    for (const c of cands) if (okModel(c)) return { model: c, providerId: p.id };
  }
  return null;
}

/* compact swap note persisted in the logs: "from → to [caps]" */
function swapNote(from, to, needCaps) {
  const caps = (needCaps || []).map(c => MODEL_CAPS[c] ? MODEL_CAPS[c].fa : c).join('، ');
  return `${from}→${to}${caps ? ' · ' + caps : ''}`;
}
