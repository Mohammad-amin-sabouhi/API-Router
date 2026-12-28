/* ================================================================
   Format conversion engine
   ------------------------
   IR (internal representation) lets any ingest format be served by
   any upstream engine:
     ingest:  OpenAI | Anthropic | Gemini  →  IR
     upstream engine: openai | anthropic | gemini  ←  IR
   Same-format requests are passed through untouched (only the model
   name and auth headers are rewritten), so zero conversion loss in
   the common case.
   ================================================================ */

/* ---------- SSE parsing / writing ---------- */
class SSEParser {
  constructor() { this.buf = ''; this.done = false; }
  /* feed a string chunk, returns array of {data:str} events (without [DONE]) */
  feed(text) {
    this.buf += text;
    const out = [];
    let idx;
    while ((idx = this.buf.indexOf('\n\n')) >= 0) {
      const raw = this.buf.slice(0, idx);
      this.buf = this.buf.slice(idx + 2);
      const dataLines = [];
      for (const line of raw.split('\n')) {
        if (line.startsWith('data:')) dataLines.push(line.slice(5).replace(/^ /, ''));
        else if (line.startsWith('event:')) { /* keep protocol-agnostic */ }
      }
      if (!dataLines.length) continue;
      const data = dataLines.join('\n');
      if (data.trim() === '[DONE]') { this.done = true; continue; }
      out.push(data);
    }
    return out;
  }
  flush() {
    const rest = this.buf.trim();
    this.buf = '';
    if (!rest || !rest.startsWith('data:')) return [];
    const data = rest.split('\n').filter(l => l.startsWith('data:')).map(l => l.slice(5).replace(/^ /, '')).join('\n');
    if (!data || data.trim() === '[DONE]') return [];
    return [data];
  }
}
function sseLine(obj) { return 'data: ' + JSON.stringify(obj) + '\n\n'; }

/* ================================================================
   REQUEST converters  (X → IR)
   ================================================================ */
function parseDataUrl(u) {
  const m = /^data:([^;]+);base64,(.*)$/s.exec(String(u || ''));
  return m ? { mime: m[1], data: m[2] } : null;
}
function openaiContentToParts(content) {
  if (typeof content === 'string') return [{ t: 'text', text: content }];
  if (!Array.isArray(content)) return [];
  const parts = [];
  for (const c of content) {
    if (!c || typeof c !== 'object') continue;
    if (c.type === 'text' && c.text != null) parts.push({ t: 'text', text: String(c.text) });
    else if (c.type === 'image_url' && c.image_url) {
      const url = c.image_url.url || '';
      const d = parseDataUrl(url);
      if (d) parts.push({ t: 'image', mime: d.mime, data: d.data });
      else if (url) parts.push({ t: 'image_url', url });
    }
  }
  if (parts.length) return parts;
  return [{ t: 'text', text: '' }];
}

function openaiReqToIR(body) {
  const ir = {
    model: body.model, stream: !!body.stream,
    system: '', messages: [],
    maxTokens: body.max_tokens != null ? body.max_tokens : (body.max_completion_tokens != null ? body.max_completion_tokens : null),
    temperature: body.temperature, topP: body.top_p,
    stop: Array.isArray(body.stop) ? body.stop : (body.stop != null ? [body.stop] : null),
    tools: [], toolChoice: null, jsonMode: false, raw: body,
  };
  for (const m of body.messages || []) {
    const role = m.role === 'assistant' ? 'assistant' : (m.role === 'tool' ? 'tool' : 'user');
    if (m.role === 'system' || m.role === 'developer') {
      ir.system += (ir.system ? '\n' : '') + (typeof m.content === 'string' ? m.content : (openaiContentToParts(m.content).map(p => p.text || '').join('\n')));
      continue;
    }
    if (role === 'tool') {
      ir.messages.push({ role: 'tool', parts: [{ t: 'tool_result', id: m.tool_call_id || '', content: typeof m.content === 'string' ? m.content : JSON.stringify(m.content ?? '') }] });
      continue;
    }
    const parts = openaiContentToParts(m.content);
    if (role === 'assistant' && Array.isArray(m.tool_calls)) {
      for (const tc of m.tool_calls) {
        if (!tc || !tc.function) continue;
        let args = {};
        try { args = JSON.parse(tc.function.arguments || '{}'); } catch { args = {}; }
        parts.push({ t: 'tool_use', id: tc.id || ('call_' + randomHex(8)), name: tc.function.name, args });
      }
    }
    ir.messages.push({ role, parts });
  }
  if (Array.isArray(body.tools)) {
    for (const t of body.tools) {
      if (t && t.type === 'function' && t.function) ir.tools.push({ name: t.function.name, desc: t.function.description || '', params: t.function.parameters || { type: 'object', properties: {} } });
    }
  }
  if (body.tool_choice === 'auto' || body.tool_choice === 'none' || body.tool_choice === 'required') ir.toolChoice = body.tool_choice;
  else if (body.tool_choice && body.tool_choice.function && body.tool_choice.function.name) ir.toolChoice = { name: body.tool_choice.function.name };
  if (body.response_format && (body.response_format.type === 'json_object' || (body.response_format.type === 'json_schema'))) ir.jsonMode = true;
  return ir;
}

function anthropicReqToIR(body) {
  const ir = {
    model: body.model, stream: !!body.stream,
    system: '', messages: [],
    maxTokens: body.max_tokens != null ? body.max_tokens : null,
    temperature: body.temperature, topP: body.top_p,
    stop: Array.isArray(body.stop_sequences) ? body.stop_sequences : null,
    tools: [], toolChoice: null, jsonMode: false, raw: body,
  };
  const sys = body.system;
  if (typeof sys === 'string') ir.system = sys;
  else if (Array.isArray(sys)) ir.system = sys.map(b => b.text || '').join('\n');
  for (const m of body.messages || []) {
    const role = m.role === 'assistant' ? 'assistant' : 'user';
    let content = m.content;
    if (typeof content === 'string') content = [{ type: 'text', text: content }];
    const parts = [];
    for (const b of content || []) {
      if (b.type === 'text') parts.push({ t: 'text', text: b.text || '' });
      else if (b.type === 'image' && b.source) {
        if (b.source.type === 'base64') parts.push({ t: 'image', mime: b.source.media_type || 'image/png', data: b.source.data });
        else if (b.source.type === 'url') parts.push({ t: 'image_url', url: b.source.url });
      } else if (b.type === 'tool_use') parts.push({ t: 'tool_use', id: b.id, name: b.name, args: b.input || {} });
      else if (b.type === 'tool_result') {
        let txt = '';
        if (typeof b.content === 'string') txt = b.content;
        else if (Array.isArray(b.content)) txt = b.content.map(x => x.text || '').join('\n');
        parts.push({ t: 'tool_result', id: b.tool_use_id, name: b.name || '', content: txt, isError: !!b.is_error });
      }
      /* 'thinking' blocks are dropped */
    }
    ir.messages.push({ role, parts });
  }
  for (const t of body.tools || []) ir.tools.push({ name: t.name, desc: t.description || '', params: t.input_schema || { type: 'object', properties: {} } });
  if (body.tool_choice) {
    if (body.tool_choice.type === 'auto' || body.tool_choice.type === 'none' || body.tool_choice.type === 'any') ir.toolChoice = body.tool_choice.type === 'any' ? 'required' : body.tool_choice.type;
    else if (body.tool_choice.type === 'tool' && body.tool_choice.name) ir.toolChoice = { name: body.tool_choice.name };
  }
  return ir;
}

function geminiReqToIR(body) {
  const ir = {
    model: body.model, stream: !!body.stream,
    system: '', messages: [],
    maxTokens: null, temperature: null, topP: null, stop: null,
    tools: [], toolChoice: null, jsonMode: false, raw: body,
  };
  const g = body.generationConfig || {};
  ir.maxTokens = g.maxOutputTokens != null ? g.maxOutputTokens : null;
  ir.temperature = g.temperature != null ? g.temperature : null;
  ir.topP = g.topP != null ? g.topP : null;
  ir.stop = Array.isArray(g.stopSequences) ? g.stopSequences : null;
  if (g.responseMimeType === 'application/json') ir.jsonMode = true;
  const si = body.systemInstruction;
  if (si) {
    if (typeof si === 'string') ir.system = si;
    else if (si.parts) ir.system = si.parts.map(p => p.text || '').join('\n');
  }
  for (const c of body.contents || []) {
    const role = c.role === 'model' ? 'assistant' : 'user';
    const parts = [];
    for (const p of c.parts || []) {
      if (p.text != null) parts.push({ t: 'text', text: String(p.text) });
      else if (p.inlineData) parts.push({ t: 'image', mime: p.inlineData.mimeType || 'image/png', data: p.inlineData.data });
      else if (p.fileData && p.fileData.fileUri) parts.push({ t: 'image_url', url: p.fileData.fileUri });
      else if (p.functionCall) parts.push({ t: 'tool_use', id: p.functionCall.__id || ('call_' + (p.functionCall.name || '') + '_' + parts.length), name: p.functionCall.name, args: p.functionCall.args || {} });
      else if (p.functionResponse) parts.push({ t: 'tool_result', id: p.functionResponse.__id || '', name: p.functionResponse.name || '', content: typeof p.functionResponse.response === 'string' ? p.functionResponse.response : JSON.stringify(p.functionResponse.response ?? '') });
    }
    ir.messages.push({ role, parts });
  }
  for (const t of body.tools || []) {
    for (const d of (t.functionDeclarations || [])) ir.tools.push({ name: d.name, desc: d.description || '', params: d.parameters || { type: 'object', properties: {} } });
  }
  return ir;
}

/* ================================================================
   REQUEST converters  (IR → engine body)
   ================================================================ */
function irToOpenaiBody(ir) {
  const out = { model: ir.model, messages: [] };
  if (ir.stream) out.stream = true;
  if (ir.system) out.messages.push({ role: 'system', content: ir.system });
  for (const m of ir.messages) {
    if (m.role === 'tool') { for (const p of m.parts) out.messages.push({ role: 'tool', tool_call_id: p.id, content: p.content }); continue; }
    const texts = [], images = [], toolUses = [], toolResults = [];
    for (const p of m.parts) {
      if (p.t === 'text') texts.push(p.text);
      else if (p.t === 'image') images.push({ type: 'image_url', image_url: { url: `data:${p.mime};base64,${p.data}` } });
      else if (p.t === 'image_url') images.push({ type: 'image_url', image_url: { url: p.url } });
      else if (p.t === 'tool_use') toolUses.push(p);
      else if (p.t === 'tool_result') toolResults.push(p);
    }
    if (m.role === 'assistant') {
      if (images.length) { /* assistant images not supported in openai — append as text */ }
      const msg = { role: 'assistant', content: texts.join('\n') || null };
      if (toolUses.length) {
        msg.tool_calls = toolUses.map(tc => ({ id: tc.id, type: 'function', function: { name: tc.name, arguments: JSON.stringify(tc.args || {}) } }));
      }
      out.messages.push(msg);
    } else {
      /* user: merge tool_results (as tool messages) + then user content */
      for (const tr of toolResults) out.messages.push({ role: 'tool', tool_call_id: tr.id, content: tr.content });
      const content = [];
      for (const t of texts) content.push({ type: 'text', text: t });
      for (const im of images) content.push(im);
      if (!content.length) content.push({ type: 'text', text: '' });
      const usePlain = content.length === 1 && content[0].type === 'text';
      out.messages.push({ role: 'user', content: usePlain ? content[0].text : content });
    }
  }
  if (ir.maxTokens != null) out.max_tokens = ir.maxTokens;
  if (ir.temperature != null) out.temperature = ir.temperature;
  if (ir.topP != null) out.top_p = ir.topP;
  if (ir.stop) out.stop = ir.stop;
  if (ir.tools.length) {
    out.tools = ir.tools.map(t => ({ type: 'function', function: { name: t.name, description: t.desc, parameters: t.params } }));
    if (ir.toolChoice === 'auto' || ir.toolChoice === 'none' || ir.toolChoice === 'required') out.tool_choice = ir.toolChoice;
    else if (ir.toolChoice && ir.toolChoice.name) out.tool_choice = { type: 'function', function: { name: ir.toolChoice.name } };
  }
  if (ir.jsonMode) out.response_format = { type: 'json_object' };
  return out;
}

function irToAnthropicBody(ir) {
  const out = { model: ir.model, max_tokens: ir.maxTokens != null ? ir.maxTokens : 4096, messages: [] };
  if (ir.stream) out.stream = true;
  if (ir.system) out.system = ir.system;
  if (ir.temperature != null) out.temperature = ir.temperature;
  if (ir.topP != null) out.top_p = ir.topP;
  if (ir.stop) out.stop_sequences = ir.stop;
  for (const m of ir.messages) {
    const role = m.role === 'assistant' ? 'assistant' : 'user';
    if (m.role === 'tool') {
      const blocks = m.parts.map(p => ({ type: 'tool_result', tool_use_id: p.id, content: p.content || '' }));
      const last = out.messages[out.messages.length - 1];
      if (last && last.role === 'user') last.content.push(...blocks);
      else out.messages.push({ role: 'user', content: blocks });
      continue;
    }
    const blocks = [];
    for (const p of m.parts) {
      if (p.t === 'text') blocks.push({ type: 'text', text: p.text });
      else if (p.t === 'image') blocks.push({ type: 'image', source: { type: 'base64', media_type: p.mime, data: p.data } });
      else if (p.t === 'image_url') blocks.push({ type: 'text', text: `[image: ${p.url}]` });
      else if (p.t === 'tool_use') blocks.push({ type: 'tool_use', id: p.id, name: p.name, input: p.args || {} });
      else if (p.t === 'tool_result') blocks.push({ type: 'tool_result', tool_use_id: p.id, content: p.content || '' });
    }
    const last = out.messages[out.messages.length - 1];
    if (last && last.role === role) last.content.push(...blocks);
    else out.messages.push({ role, content: blocks.length ? blocks : [{ type: 'text', text: '' }] });
  }
  /* anthropic requires first message to be user */
  if (out.messages.length && out.messages[0].role !== 'user') {
    out.messages.unshift({ role: 'user', content: [{ type: 'text', text: '' }] });
  }
  if (ir.tools.length) {
    out.tools = ir.tools.map(t => ({ name: t.name, description: t.desc, input_schema: t.params }));
    if (ir.toolChoice === 'auto' || ir.toolChoice === 'none') out.tool_choice = { type: ir.toolChoice };
    else if (ir.toolChoice === 'required') out.tool_choice = { type: 'any' };
    else if (ir.toolChoice && ir.toolChoice.name) out.tool_choice = { type: 'tool', name: ir.toolChoice.name };
  }
  return out;
}

function irToGeminiBody(ir) {
  const out = { contents: [] };
  const gc = {};
  if (ir.maxTokens != null) gc.maxOutputTokens = ir.maxTokens;
  if (ir.temperature != null) gc.temperature = ir.temperature;
  if (ir.topP != null) gc.topP = ir.topP;
  if (ir.stop) gc.stopSequences = ir.stop;
  if (ir.jsonMode) gc.responseMimeType = 'application/json';
  if (Object.keys(gc).length) out.generationConfig = gc;
  if (ir.system) out.systemInstruction = { parts: [{ text: ir.system }] };
  const pushParts = (role, parts) => {
    const gparts = [];
    for (const p of parts) {
      if (p.t === 'text') gparts.push({ text: p.text });
      else if (p.t === 'image') gparts.push({ inlineData: { mimeType: p.mime, data: p.data } });
      else if (p.t === 'image_url') gparts.push({ fileData: { fileUri: p.url } });
      else if (p.t === 'tool_use') gparts.push({ functionCall: { name: p.name, args: p.args || {} } });
      else if (p.t === 'tool_result') gparts.push({ functionResponse: { name: p.name, response: { result: p.content || '' } } });
    }
    if (!gparts.length) gparts.push({ text: '' });
    const last = out.contents[out.contents.length - 1];
    if (last && last.role === role) last.parts.push(...gparts);
    else out.contents.push({ role, parts: gparts });
  };
  for (const m of ir.messages) {
    const role = m.role === 'assistant' ? 'model' : 'user';
    pushParts(role, m.parts);
  }
  if (ir.tools.length) out.tools = [{ functionDeclarations: ir.tools.map(t => ({ name: t.name, description: t.desc, parameters: t.params })) }];
  return out;
}

/* ================================================================
   RESPONSE converters (engine response → IRR)
   ================================================================ */
function openaiRespToIRR(j) {
  const ch = (j.choices && j.choices[0]) || {};
  const msg = ch.message || {};
  const irr = { text: '', toolCalls: [], finish: ch.finish_reason || 'stop', usage: { in: 0, out: 0 } };
  if (typeof msg.content === 'string') irr.text = msg.content;
  else if (Array.isArray(msg.content)) irr.text = msg.content.map(c => c.text || '').join('');
  for (const tc of msg.tool_calls || []) {
    if (!tc || !tc.function) continue;
    let args = {};
    try { args = JSON.parse(tc.function.arguments || '{}'); } catch { args = {}; }
    irr.toolCalls.push({ id: tc.id || ('call_' + randomHex(8)), name: tc.function.name, args });
  }
  if (j.usage) { irr.usage.in = j.usage.prompt_tokens || 0; irr.usage.out = j.usage.completion_tokens || 0; }
  return irr;
}
function irrToOpenaiResp(irr, model) {
  const msg = { role: 'assistant', content: irr.text || null };
  if (irr.toolCalls && irr.toolCalls.length) {
    msg.tool_calls = irr.toolCalls.map(tc => ({ id: tc.id, type: 'function', function: { name: tc.name, arguments: JSON.stringify(tc.args || {}) } }));
  }
  if (msg.content == null && !msg.tool_calls) msg.content = '';
  return {
    id: 'chatcmpl-' + randomHex(12), object: 'chat.completion', created: Math.floor(nowMs() / 1000), model: model || 'api-panel',
    choices: [{ index: 0, message: msg, finish_reason: irr.toolCalls && irr.toolCalls.length ? 'tool_calls' : (irr.finish || 'stop') }],
    usage: { prompt_tokens: irr.usage.in || 0, completion_tokens: irr.usage.out || 0, total_tokens: (irr.usage.in || 0) + (irr.usage.out || 0) },
  };
}

function anthropicRespToIRR(j) {
  const irr = { text: '', toolCalls: [], finish: 'stop', usage: { in: 0, out: 0 } };
  for (const b of j.content || []) {
    if (b.type === 'text') irr.text += b.text || '';
    else if (b.type === 'tool_use') irr.toolCalls.push({ id: b.id, name: b.name, args: b.input || {} });
  }
  const sr = j.stop_reason;
  irr.finish = sr === 'tool_use' ? 'tool_calls' : sr === 'max_tokens' ? 'length' : 'stop';
  if (j.usage) { irr.usage.in = j.usage.input_tokens || 0; irr.usage.out = j.usage.output_tokens || 0; }
  return irr;
}
function irrToAnthropicResp(irr, model) {
  const content = [];
  if (irr.text) content.push({ type: 'text', text: irr.text });
  for (const tc of irr.toolCalls || []) content.push({ type: 'tool_use', id: tc.id, name: tc.name, input: tc.args || {} });
  if (!content.length) content.push({ type: 'text', text: '' });
  return {
    id: 'msg_' + randomHex(12), type: 'message', role: 'assistant', model: model || 'api-panel',
    content,
    stop_reason: irr.toolCalls && irr.toolCalls.length ? 'tool_use' : (irr.finish === 'length' ? 'max_tokens' : 'end_turn'),
    stop_sequence: null,
    usage: { input_tokens: irr.usage.in || 0, output_tokens: irr.usage.out || 0 },
  };
}

function geminiRespToIRR(j) {
  const irr = { text: '', toolCalls: [], finish: 'stop', usage: { in: 0, out: 0 } };
  const cand = (j.candidates && j.candidates[0]) || {};
  for (const p of (cand.content && cand.content.parts) || []) {
    if (p.text != null) irr.text += p.text;
    else if (p.functionCall) irr.toolCalls.push({ id: 'call_' + (p.functionCall.name || 'fn') + '_' + randomHex(4), name: p.functionCall.name, args: p.functionCall.args || {} });
  }
  const fr = cand.finishReason;
  irr.finish = fr === 'MAX_TOKENS' ? 'length' : (irr.toolCalls.length ? 'tool_calls' : 'stop');
  const u = j.usageMetadata || {};
  irr.usage.in = u.promptTokenCount || 0; irr.usage.out = u.candidatesTokenCount || u.totalTokenCount || 0;
  return irr;
}
function irrToGeminiResp(irr, model) {
  const parts = [];
  if (irr.text) parts.push({ text: irr.text });
  for (const tc of irr.toolCalls || []) parts.push({ functionCall: { name: tc.name, args: tc.args || {} } });
  if (!parts.length) parts.push({ text: '' });
  return {
    modelVersion: model || 'api-panel',
    candidates: [{ content: { role: 'model', parts }, finishReason: irr.toolCalls && irr.toolCalls.length ? 'STOP' : (irr.finish === 'length' ? 'MAX_TOKENS' : 'STOP'), index: 0 }],
    usageMetadata: { promptTokenCount: irr.usage.in || 0, candidatesTokenCount: irr.usage.out || 0, totalTokenCount: (irr.usage.in || 0) + (irr.usage.out || 0) },
  };
}

/* ================================================================
   STREAMING converters (engine SSE → IR events)
   IR events: {t:'text',v} {t:'tool_start',idx,id,name} {t:'tool_delta',idx,v}
              {t:'finish',reason} {t:'usage',in,out} {t:'done'}
   ================================================================ */
function openaiChunkToIREvents(obj, st) {
  const evs = [];
  const ch = (obj.choices && obj.choices[0]) || {};
  const d = ch.delta || {};
  if (d.content) evs.push({ t: 'text', v: d.content });
  for (const tc of d.tool_calls || []) {
    const idx = tc.index || 0;
    if (tc.id && !st.openaiTools.has(idx)) { st.openaiTools.set(idx, true); evs.push({ t: 'tool_start', idx, id: tc.id, name: tc.function && tc.function.name }); }
    if (tc.function && tc.function.arguments) evs.push({ t: 'tool_delta', idx, v: tc.function.arguments });
  }
  if (ch.finish_reason) evs.push({ t: 'finish', reason: ch.finish_reason });
  if (obj.usage) evs.push({ t: 'usage', in: obj.usage.prompt_tokens || 0, out: obj.usage.completion_tokens || 0 });
  return evs;
}
function anthropicEventToIREvents(obj, st) {
  const evs = [];
  switch (obj.type) {
    case 'message_start': {
      const u = (obj.message && obj.message.usage) || {};
      evs.push({ t: 'usage', in: u.input_tokens || 0, out: 0 });
      break;
    }
    case 'content_block_start': {
      const b = obj.content_block || {};
      if (b.type === 'tool_use') { st.anthToolIdx = (st.anthToolIdx == null ? -1 : st.anthToolIdx) + 1; evs.push({ t: 'tool_start', idx: st.anthToolIdx, id: b.id, name: b.name }); }
      break;
    }
    case 'content_block_delta': {
      const d = obj.delta || {};
      if (d.type === 'text_delta' && d.text) evs.push({ t: 'text', v: d.text });
      else if (d.type === 'input_json_delta' && d.partial_json) evs.push({ t: 'tool_delta', idx: st.anthToolIdx || 0, v: d.partial_json });
      break;
    }
    case 'message_delta': {
      const d = obj.delta || {};
      const u = obj.usage || {};
      if (d.stop_reason) evs.push({ t: 'finish', reason: d.stop_reason === 'tool_use' ? 'tool_calls' : d.stop_reason === 'max_tokens' ? 'length' : 'stop' });
      if (u.output_tokens) evs.push({ t: 'usage', in: 0, out: u.output_tokens });
      break;
    }
    case 'message_stop': evs.push({ t: 'done' }); break;
  }
  return evs;
}
function geminiChunkToIREvents(obj, st) {
  const evs = [];
  const cand = (obj.candidates && obj.candidates[0]) || {};
  for (const p of (cand.content && cand.content.parts) || []) {
    if (p.text != null) evs.push({ t: 'text', v: p.text });
    else if (p.functionCall) {
      st.gToolIdx = (st.gToolIdx == null ? -1 : st.gToolIdx) + 1;
      const idx = st.gToolIdx;
      evs.push({ t: 'tool_start', idx, id: 'call_' + (p.functionCall.name || 'fn') + '_' + idx, name: p.functionCall.name });
      evs.push({ t: 'tool_delta', idx, v: JSON.stringify(p.functionCall.args || {}) });
    }
  }
  if (cand.finishReason) evs.push({ t: 'finish', reason: cand.finishReason === 'MAX_TOKENS' ? 'length' : 'stop' });
  if (obj.usageMetadata) {
    const u = obj.usageMetadata;
    evs.push({ t: 'usage', in: u.promptTokenCount || 0, out: u.candidatesTokenCount || u.totalTokenCount || 0 });
  }
  return evs;
}

/* which SSE line → IR events, per engine */
function engineSSEToIREvents(engine, dataStr, st) {
  let obj = null;
  try { obj = JSON.parse(dataStr); } catch { return []; }
  if (engine === 'openai') return openaiChunkToIREvents(obj, st);
  if (engine === 'anthropic') return anthropicEventToIREvents(obj, st);
  if (engine === 'gemini') return geminiChunkToIREvents(obj, st);
  return [];
}

/* ---------- IR events → engine SSE lines ---------- */
function openaiChunk(model, delta, finish, st) {
  if (!st.oid) st.oid = 'chatcmpl-' + randomHex(12);
  const chunk = { id: st.oid, object: 'chat.completion.chunk', created: Math.floor(nowMs() / 1000), model: model, choices: [{ index: 0, delta, finish_reason: finish || null }] };
  return sseLine(chunk);
}
function IREventsToOpenaiSSE(evs, model, st, includeUsage) {
  let out = '';
  for (const ev of evs) {
    if (ev.t === 'text') { if (!st.openaiSentRole) { out += openaiChunk(model, { role: 'assistant', content: ev.v }, null, st); st.openaiSentRole = true; } else out += openaiChunk(model, { content: ev.v }, null, st); }
    else if (ev.t === 'tool_start') {
      const delta = { tool_calls: [{ index: ev.idx, id: ev.id, type: 'function', function: { name: ev.name, arguments: '' } }] };
      if (!st.openaiSentRole) { delta.role = 'assistant'; st.openaiSentRole = true; }
      out += openaiChunk(model, delta, null, st);
    }
    else if (ev.t === 'tool_delta') out += openaiChunk(model, { tool_calls: [{ index: ev.idx, function: { arguments: ev.v } }] }, null, st);
    else if (ev.t === 'usage') { st.usageIn = ev.in; st.usageOut = ev.out; }
    else if (ev.t === 'finish') st.finish = ev.reason;
    else if (ev.t === 'done') { /* handled at end */ }
  }
  return out;
}
function openaiSSEFinish(model, st, includeUsage) {
  let out = openaiChunk(model, {}, st.finish || 'stop', st);
  if (includeUsage) {
    out += sseLine({ id: st.oid || ('chatcmpl-' + randomHex(12)), object: 'chat.completion.chunk', created: Math.floor(nowMs() / 1000), model, choices: [], usage: { prompt_tokens: st.usageIn || 0, completion_tokens: st.usageOut || 0, total_tokens: (st.usageIn || 0) + (st.usageOut || 0) } });
  }
  out += 'data: [DONE]\n\n';
  return out;
}

function IREventsToAnthropicSSE(evs, model, st) {
  let out = '';
  for (const ev of evs) {
    if (ev.t === 'text') {
      if (!st.anthStarted) {
        out += sseLine({ type: 'message_start', message: { id: 'msg_' + randomHex(12), type: 'message', role: 'assistant', model, content: [], stop_reason: null, usage: { input_tokens: 0, output_tokens: 0 } } });
        st.anthStarted = true;
        st.anthBlock = -1;
      }
      if (!st.anthTextOpen) { st.anthBlock += 1; out += sseLine({ type: 'content_block_start', index: st.anthBlock, content_block: { type: 'text', text: '' } }); st.anthTextOpen = true; }
      out += sseLine({ type: 'content_block_delta', index: st.anthBlock, delta: { type: 'text_delta', text: ev.v } });
    }
    else if (ev.t === 'tool_start') {
      if (!st.anthStarted) {
        out += sseLine({ type: 'message_start', message: { id: 'msg_' + randomHex(12), type: 'message', role: 'assistant', model, content: [], stop_reason: null, usage: { input_tokens: 0, output_tokens: 0 } } });
        st.anthStarted = true; st.anthBlock = -1;
      }
      if (st.anthTextOpen) { out += sseLine({ type: 'content_block_stop', index: st.anthBlock }); st.anthTextOpen = false; }
      st.anthBlock += 1;
      out += sseLine({ type: 'content_block_start', index: st.anthBlock, content_block: { type: 'tool_use', id: ev.id, name: ev.name, input: {} } });
      st.anthToolIdx = ev.idx;
    }
    else if (ev.t === 'tool_delta') out += sseLine({ type: 'content_block_delta', index: st.anthBlock, delta: { type: 'input_json_delta', partial_json: ev.v } });
    else if (ev.t === 'usage') { st.usageIn = ev.in; st.usageOut = ev.out; }
    else if (ev.t === 'finish') st.finish = ev.reason;
  }
  return out;
}
function anthropicSSEFinish(st) {
  let out = '';
  if (st.anthTextOpen || st.anthBlock >= 0) out += sseLine({ type: 'content_block_stop', index: Math.max(0, st.anthBlock || 0) });
  out += sseLine({ type: 'message_delta', delta: { stop_reason: st.finish === 'tool_calls' ? 'tool_use' : st.finish === 'length' ? 'max_tokens' : 'end_turn', stop_sequence: null }, usage: { output_tokens: st.usageOut || 0 } });
  out += sseLine({ type: 'message_stop' });
  return out;
}

function IREventsToGeminiSSE(evs, model, st) {
  let out = '';
  for (const ev of evs) {
    if (ev.t === 'text') out += sseLine({ candidates: [{ content: { role: 'model', parts: [{ text: ev.v }] }, index: 0 }] });
    else if (ev.t === 'tool_start') { st.gCalls = st.gCalls || []; st.gCalls[ev.idx] = { name: ev.name, args: '' }; }
    else if (ev.t === 'tool_delta' && st.gCalls) { st.gCalls[ev.idx].args += ev.v; }
    else if (ev.t === 'usage') { st.usageIn = ev.in; st.usageOut = ev.out; }
    else if (ev.t === 'finish') st.finish = ev.reason;
  }
  return out;
}
function geminiSSEFinish(model, st) {
  let out = '';
  if (st.gCalls) {
    for (const c of st.gCalls) {
      if (!c) continue;
      let args = {};
      try { args = JSON.parse(c.args || '{}'); } catch { args = {}; }
      out += sseLine({ candidates: [{ content: { role: 'model', parts: [{ functionCall: { name: c.name, args } }] }, index: 0 }] });
    }
  }
  const finishReason = st.finish === 'length' ? 'MAX_TOKENS' : 'STOP';
  out += sseLine({ candidates: [{ content: { role: 'model', parts: [{ text: '' }] }, finishReason, index: 0 }], usageMetadata: { promptTokenCount: st.usageIn || 0, candidatesTokenCount: st.usageOut || 0, totalTokenCount: (st.usageIn || 0) + (st.usageOut || 0) } });
  return out;
}

/* ================================================================
   Embeddings conversion
   ================================================================ */
function geminiEmbedBody(irModel, body) {
  /* OpenAI {model, input: string|string[]|array-of-number[][], encoding_format} → Gemini batchEmbedContents */
  const inputs = Array.isArray(body.input) ? body.input : [body.input];
  const requests = inputs.map(x => ({
    model: `models/${irModel}`,
    content: { parts: typeof x === 'string' ? [{ text: x }] : (Array.isArray(x) ? [{ text: x.map(String).join(' ') }] : [{ text: String(x) }]) },
  }));
  return { requests };
}
function geminiEmbedToOpenai(j, model) {
  const data = (j.embeddings || []).map((e, i) => ({
    object: 'embedding', index: i,
    embedding: (e.values || e.value || []),
  }));
  return { object: 'list', data, model, usage: { prompt_tokens: 0, total_tokens: 0 } };
}

/* ================================================================
   Cloudflare Workers AI conversion (binding `AI`, no key needed)
   Chat models accept OpenAI-style {messages:[{role,content}]} and
   return {response:"…"} (some builds wrap in {result:{…}}) —
   streaming emits SSE chunks {"response":"…"}.
   ================================================================ */
function irToWorkersBody(ir) {
  const msgs = [];
  if (ir.system) msgs.push({ role: 'system', content: ir.system });
  for (const m of ir.messages || []) {
    if (m.role === 'tool') continue; /* tool roles not supported — dropped */
    const text = (m.parts || []).filter(p => p.t === 'text').map(p => p.text || '').join('\n');
    const role = m.role === 'assistant' ? 'assistant' : 'user';
    const last = msgs[msgs.length - 1];
    if (last && last.role === role) last.content += '\n' + text;
    else msgs.push({ role, content: text });
  }
  if (!msgs.length) msgs.push({ role: 'user', content: '' });
  const body = { messages: msgs };
  if (ir.maxTokens != null) body.max_tokens = ir.maxTokens;
  if (ir.temperature != null) body.temperature = ir.temperature;
  if (ir.stream) body.stream = true;
  return body;
}
function workersRespToIRR(j) {
  const r = j && j.result != null ? j.result : j;
  const text = String((r && (r.response ?? r.text)) ?? '');
  const u = (r && r.usage) || {};
  return {
    text,
    finish: 'stop',
    toolCalls: [],
    usage: { in: u.prompt_tokens || u.input_tokens || 0, out: u.completion_tokens || u.output_tokens || 0 },
  };
}
/* SSE chunk {"response":"…"} / {result:{response:"…"}} → IR events */
function workersChunkToIREvents(obj, st) {
  const evs = [];
  const r = obj && obj.result != null ? obj.result : obj;
  if (r && typeof r.response === 'string') {
    if (r.response) evs.push({ t: 'text', v: r.response });
  } else if (r && typeof r.text === 'string') {
    if (r.text) evs.push({ t: 'text', v: r.text });
  }
  const u = (r && r.usage) || {};
  if (u && (u.prompt_tokens || u.input_tokens || u.completion_tokens || u.output_tokens)) {
    evs.push({ t: 'usage', in: u.prompt_tokens || u.input_tokens || 0, out: u.completion_tokens || u.output_tokens || 0 });
  }
  return evs;
}
