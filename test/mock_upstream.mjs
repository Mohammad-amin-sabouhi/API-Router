/* Mock upstream providers — patches global fetch, captures requests */

export const CAPTURED = [];

function sseBody(lines) {
  return lines.map(l => 'data: ' + JSON.stringify(l) + '\n\n').join('') + 'data: [DONE]\n\n';
}
function sse(lines) {
  return new Response(sseBody(lines), { status: 200, headers: { 'Content-Type': 'text/event-stream' } });
}

const OPENAI_TEXT = (model, body) => ({
  id: 'chatcmpl-mock', object: 'chat.completion', created: 1700000000, model,
  choices: [{ index: 0, message: { role: 'assistant', content: 'PONG:' + echoSeed(body) }, finish_reason: 'stop' }],
  usage: { prompt_tokens: 11, completion_tokens: 7, total_tokens: 18 },
});
const OPENAI_TOOL = (model) => ({
  id: 'chatcmpl-mock', object: 'chat.completion', created: 1700000000, model,
  choices: [{ index: 0, message: { role: 'assistant', content: null, tool_calls: [{ id: 'call_abc123', type: 'function', function: { name: 'get_weather', arguments: '{"city":"Tehran"}' } }] }, finish_reason: 'tool_calls' }],
  usage: { prompt_tokens: 12, completion_tokens: 9, total_tokens: 21 },
});
const ANTHROPIC_TEXT = (model, body) => ({
  id: 'msg_mock', type: 'message', role: 'assistant', model,
  content: [{ type: 'text', text: 'PONG-ANTHROPIC:' + echoSeed(body) }],
  stop_reason: 'end_turn', stop_sequence: null,
  usage: { input_tokens: 13, output_tokens: 6 },
});
const ANTHROPIC_TOOL = (model) => ({
  id: 'msg_mock', type: 'message', role: 'assistant', model,
  content: [{ type: 'tool_use', id: 'toolu_mock1', name: 'get_weather', input: { city: 'Tehran' } }],
  stop_reason: 'tool_use', stop_sequence: null,
  usage: { input_tokens: 13, output_tokens: 8 },
});
const GEMINI_TEXT = (model, body) => ({
  modelVersion: model,
  candidates: [{ content: { role: 'model', parts: [{ text: 'PONG-GEMINI:' + echoSeed(body) }] }, finishReason: 'STOP', index: 0 }],
  usageMetadata: { promptTokenCount: 14, candidatesTokenCount: 5, totalTokenCount: 19 },
});

function echoSeed(body) {
  try {
    const j = typeof body === 'string' ? JSON.parse(body) : body;
    const flat = x => typeof x === 'string' ? x : (Array.isArray(x) ? x.map(c => c.text || '').join('') : JSON.stringify(x || ''));
    if (j && j.messages) {
      const first = j.messages.find(m => m.role !== 'system' && m.role !== 'developer') || j.messages[0];
      return flat(first.content).slice(0, 24);
    }
    if (j && j.contents) {
      const t = (j.contents[0].parts || []).map(p => p.text || '').join('');
      return t.slice(0, 24);
    }
    if (j && j.input) return String(typeof j.input === 'string' ? j.input : 'embed-input').slice(0, 20);
  } catch {}
  return 'seed';
}

function openaiStream(model, body) {
  const text = 'STREAM-PONG:' + echoSeed(body);
  const chunks = [
    { id: 'cs1', object: 'chat.completion.chunk', created: 1700000000, model, choices: [{ index: 0, delta: { role: 'assistant', content: '' }, finish_reason: null }] },
    { id: 'cs1', object: 'chat.completion.chunk', created: 1700000000, model, choices: [{ index: 0, delta: { content: text.slice(0, 8) }, finish_reason: null }] },
    { id: 'cs1', object: 'chat.completion.chunk', created: 1700000000, model, choices: [{ index: 0, delta: { content: text.slice(8) }, finish_reason: null }] },
    { id: 'cs1', object: 'chat.completion.chunk', created: 1700000000, model, choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] },
    { id: 'cs1', object: 'chat.completion.chunk', created: 1700000000, model, choices: [], usage: { prompt_tokens: 11, completion_tokens: 7, total_tokens: 18 } },
  ];
  return sse(chunks);
}
function anthropicStream(model, body) {
  const text = 'ANTH-STREAM:' + echoSeed(body);
  return new Response([
    'data: ' + JSON.stringify({ type: 'message_start', message: { id: 'msg_s', type: 'message', role: 'assistant', model, content: [], stop_reason: null, usage: { input_tokens: 13, output_tokens: 1 } } }) + '\n\n',
    'data: ' + JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } }) + '\n\n',
    'data: ' + JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: text.slice(0, 9) } }) + '\n\n',
    'data: ' + JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: text.slice(9) } }) + '\n\n',
    'data: ' + JSON.stringify({ type: 'content_block_stop', index: 0 }) + '\n\n',
    'data: ' + JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn', stop_sequence: null }, usage: { output_tokens: 6 } }) + '\n\n',
    'data: ' + JSON.stringify({ type: 'message_stop' }) + '\n\n',
  ].join(''), { status: 200, headers: { 'Content-Type': 'text/event-stream' } });
}
function geminiStream(model, body) {
  const text = 'GEM-STREAM:' + echoSeed(body);
  return new Response([
    'data: ' + JSON.stringify({ candidates: [{ content: { role: 'model', parts: [{ text: text.slice(0, 7) }] }, index: 0 }] }) + '\n\n',
    'data: ' + JSON.stringify({ candidates: [{ content: { role: 'model', parts: [{ text: text.slice(7) }] }, index: 0 }] }) + '\n\n',
    'data: ' + JSON.stringify({ candidates: [{ content: { role: 'model', parts: [] }, finishReason: 'STOP', index: 0 }], usageMetadata: { promptTokenCount: 14, candidatesTokenCount: 5, totalTokenCount: 19 } }) + '\n\n',
  ].join(''), { status: 200, headers: { 'Content-Type': 'text/event-stream' } });
}

const json = (obj, status) => new Response(JSON.stringify(obj), { status: status || 200, headers: { 'Content-Type': 'application/json' } });

/* deterministic model name present in the URL path */
export function installMockUpstream() {
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input.url;
    const method = (init && init.method) || (typeof input === 'object' && input.method) || 'GET';
    const bodyText = init && init.body ? String(init.body) : '';
    let body = null;
    try { body = bodyText ? JSON.parse(bodyText) : {}; } catch { body = {}; }
    const headers = {};
    if (init && init.headers) for (const [k, v] of Object.entries(init.headers)) headers[k.toLowerCase()] = v;
    CAPTURED.push({ url, method, body, headers });

    /* ---- OpenAI-compatible mock ---- */
    if (url.startsWith('https://api.mockgpt.test')) {
      if (url.endsWith('/v1/models')) return json({ object: 'list', data: [{ id: 'gpt-4o' }, { id: 'gpt-4o-mini' }] });
      if (url.includes('/v1/chat/completions')) {
        if (body.stream) return openaiStream(body.model, body);
        if (body.tools && body.tools.length && !body.messages.some(m => m.role === 'tool')) return json(OPENAI_TOOL(body.model));
        if (body.tools) return json(OPENAI_TEXT(body.model, body)); /* after tool result */
        return json(OPENAI_TEXT(body.model, body));
      }
      if (url.includes('/v1/embeddings')) return json({ object: 'list', model: body.model, data: [{ object: 'embedding', index: 0, embedding: [0.1, 0.2, 0.3] }], usage: { prompt_tokens: 4, total_tokens: 4 } });
      if (url.includes('/v1/responses')) {
        if (body.stream) return sse([{ type: 'response.created', response: { id: 'resp_1' } }, { type: 'response.completed', response: { id: 'resp_1', usage: { input_tokens: 9, output_tokens: 6 } } }]);
        return json({ id: 'resp_mock', object: 'response', usage: { input_tokens: 9, output_tokens: 6 }, output: [{ type: 'message', content: [{ type: 'output_text', text: 'RESPONSE-PONG' }] }] });
      }
      if (url.includes('/v1/images/generations')) return json({ created: 1, data: [{ url: 'https://img.test/x.png' }] });
    }

    /* ---- Anthropic mock ---- */
    if (url.startsWith('https://api.mockclaude.test')) {
      if (url.endsWith('/v1/models')) return json({ data: [{ id: 'claude-sonnet-4-5' }, { id: 'claude-haiku-4-5' }] });
      if (url.includes('/v1/messages')) {
        if (body.stream) return anthropicStream(body.model, body);
        const hasToolResult = (body.messages || []).some(m => Array.isArray(m.content) && m.content.some(c => c.type === 'tool_result'));
        if (body.tools && body.tools.length && !hasToolResult) return json(ANTHROPIC_TOOL(body.model));
        return json(ANTHROPIC_TEXT(body.model, body));
      }
    }

    /* ---- Gemini mock ---- */
    if (url.startsWith('https://api.mockgemini.test')) {
      if (/\/models$/.test(new URL(url).pathname) || url.includes('/models?')) return json({ models: [{ name: 'models/gemini-2.5-flash' }] });
      if (url.includes(':generateContent')) {
        const model = decodeURIComponent(url.match(/models\/([^:]+):/)[1]);
        return json(GEMINI_TEXT(model, body));
      }
      if (url.includes(':streamGenerateContent')) {
        const model = decodeURIComponent(url.match(/models\/([^:]+):/)[1]);
        return geminiStream(model, body);
      }
      if (url.includes(':countTokens')) return json({ totalTokens: 42 });
      if (url.includes(':embedContent') || url.includes(':batchEmbedContents')) {
        const n = (body.requests && body.requests.length) || 1;
        return json({ embeddings: Array.from({ length: n }, (_, i) => ({ values: [0.4 + i * 0.01, 0.5, 0.6] })) });
      }
    }

    /* ---- HTML 404 (wrong Base URL — e.g. a Vercel/Next.js page) ---- */
    if (url.startsWith('https://api.html404.test')) {
      return new Response('<!DOCTYPE html><html lang="en"><head><meta charSet="utf-8"/><title>404: This page could not be found.</title></head><body><h1>404</h1><p>This page could not be found.</p></body></html>', { status: 404, headers: { 'Content-Type': 'text/html; charset=utf-8' } });
    }

    /* ---- HTML 200 (some misconfigured gateways return a page with OK) ---- */
    if (url.startsWith('https://api.html200.test')) {
      return new Response('<!DOCTYPE html><html><head><title>Welcome</title></head><body><h1>Welcome</h1></body></html>', { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8' } });
    }

    /* ---- Cloudflare Workers AI REST (multi-account) ---- */
    if (url.startsWith('https://api.cloudflare.com/client/v4/accounts/')) {
      const acc = url.match(/accounts\/([^/]+)/)[1];
      const auth = headers['authorization'] || '';
      if (auth.includes('bad-token')) return json({ success: false, errors: [{ message: 'Invalid API Token' }] }, 401);
      if (url.includes('/ai/models/search')) {
        return json({ success: true, result: [{ name: '@cf/meta/llama-3.3-70b-instruct-fp8-fast' }, { name: '@cf/baai/bge-m3' }] });
      }
      if (url.includes('/ai/v1/models')) {
        return json({ object: 'list', data: [{ id: '@cf/meta/llama-3.3-70b-instruct-fp8-fast' }] });
      }
      if (url.includes('/ai/v1/chat/completions')) {
        if (body.stream) return openaiStream(body.model, body);
        const r = OPENAI_TEXT(body.model, body);
        r.choices[0].message.content = 'CF[' + acc + ']:' + r.choices[0].message.content;
        return json(r);
      }
      if (url.includes('/ai/v1/embeddings')) {
        return json({ object: 'list', model: body.model, data: [{ object: 'embedding', index: 0, embedding: [0.1, 0.2, 0.3] }], usage: { prompt_tokens: 4, total_tokens: 4 } });
      }
    }

    /* ---- latency test providers (hedging) ---- */
    if (url.startsWith('https://api.slow.test')) {
      await new Promise(r => setTimeout(r, 450));
      return json(OPENAI_TEXT(body.model, body));
    }
    if (url.startsWith('https://api.fast.test')) {
      return json(OPENAI_TEXT(body.model, body));
    }

    /* ---- relay mock (simulates a deployed Worker /api/relay) ---- */
    if (url.startsWith('https://relay.test/api/relay')) {
      if (headers['x-relay-token'] !== 'relay-secret') {
        return new Response(JSON.stringify({ ok: false, error: 'relay_unauthorized' }), { status: 401, headers: { 'Content-Type': 'application/json', 'X-Relay-Error': '1' } });
      }
      const target = body && body.url;
      if (!target) return json({ ok: false, error: 'invalid_target' }, 400);
      const r2 = await globalThis.fetch(target, { method: (body && body.method) || 'POST', headers: (body && body.headers) || {}, body: body && body.body });
      const out = new Response(r2.body, { status: r2.status, headers: { 'Content-Type': r2.headers.get('Content-Type') || 'application/json', 'X-Relay-Upstream-Status': String(r2.status) } });
      return out;
    }

    /* ---- error providers ---- */
    if (url.startsWith('https://api.err500.test')) return json({ error: { message: 'upstream exploded', type: 'server_error', code: 500 } }, 500);
    if (url.startsWith('https://api.err401.test')) return json({ error: { message: 'bad key', type: 'invalid_request_error', code: 'invalid_api_key' } }, 401);
    if (url.startsWith('https://api.err400.test')) return json({ error: { message: 'bad request from upstream', type: 'invalid_request_error' } }, 400);

    /* ---- Pollinations (keyless free tier) ---- */
    if (url.startsWith('https://text.pollinations.ai')) {
      if (url.endsWith('/models') || url.includes('/models?')) return json([{ name: 'openai-fast' }, { name: 'openai-large' }]);
      if (url.includes('/openai')) {
        if (body.stream) return openaiStream(body.model, body);
        return json(OPENAI_TEXT(body.model, body));
      }
    }

    return realFetch(input, init);
  };
  return () => { globalThis.fetch = realFetch; };
}
