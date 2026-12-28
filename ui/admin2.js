/* ============ API Router admin — views, modals, palette, init (part 2) ============ */

/* ==================== PROVIDERS ==================== */
async function renderProviders(main) {
  main.innerHTML = `<div class="view">${viewHead('layers', 'nav.providers', 'prov.sub')}${esc(t('common.loading'))}</div>`;
  try { await loadProviders(); } catch { return; }
  renderProvidersInner(main);
}
function renderProvidersInner(main) {
  const collapsed = new Set(UI_PREFS.collapsed || []);
  const provs = STATE.providers;
  main.innerHTML = `
  <div class="view">
    ${viewHead('layers', 'nav.providers', 'prov.sub', `
      <div class="top-actions">
        <button class="btn" id="provTestAll">${icon('zap',15)} ${esc(t('actions.testAll'))}</button>
        <button class="btn primary" id="provAdd">${icon('plus',15)} ${esc(t('prov.new'))}</button>
      </div>`)}
    <div class="keys-toolbar">
      <div class="chipbar" id="provFilter">
        <button class="chip on" data-f="all">${esc(t('common.all'))} <span class="c-n">${provs.length}</span></button>
        <button class="chip" data-f="valid">${esc(t('st.valid'))} <span class="c-n">${provs.filter(p => p.status === 'valid').length}</span></button>
        <button class="chip" data-f="invalid">${esc(t('st.invalid'))} <span class="c-n">${provs.filter(p => p.status === 'invalid').length}</span></button>
        <button class="chip" data-f="unknown">${esc(t('st.unknown'))} <span class="c-n">${provs.filter(p => p.status === 'unknown' || p.status === 'warn' || p.status === 'error').length}</span></button>
      </div>
      <div class="spacer"></div>
      <button class="btn sm" id="provExpandAll">${icon('chevron',13)} ${esc(t('keys.collapseAll'))}</button>
    </div>
    <div id="provList">
      ${provs.length ? provs.map((p, i) => providerSection(p, !collapsed.has(p.id), i)).join('')
        : `<div class="empty-keys" id="provEmpty">${icon('plus',22)}<span>${esc(t('dash.empty.start'))}</span></div>`}
    </div>
  </div>`;
  let filter = 'all';
  const applyFilter = () => {
    main.querySelectorAll('.provider').forEach(el => {
      const p = provs.find(x => x.id === el.dataset.id);
      el.style.display = !p || filter === 'all' || p.status === filter ||
        (filter === 'unknown' && ['unknown','warn','error'].includes(p.status)) ? '' : 'none';
    });
  };
  main.querySelectorAll('#provFilter .chip').forEach(c => c.onclick = () => {
    main.querySelectorAll('#provFilter .chip').forEach(x => x.classList.remove('on'));
    c.classList.add('on'); filter = c.dataset.f; applyFilter();
  });
  const addBtn = main.querySelector('#provAdd');
  addBtn.onclick = () => openProviderModal();
  const emptyEl = main.querySelector('#provEmpty');
  if (emptyEl) emptyEl.onclick = () => openProviderModal();
  main.querySelector('#provTestAll').onclick = () => testAllProviders();
  main.querySelector('#provExpandAll').onclick = () => {
    const collapse = ![...main.querySelectorAll('.provider')].every(el => el.classList.contains('collapsed'));
    UI_PREFS.collapsed = collapse ? provs.map(p => p.id) : [];
    savePrefs(); renderProvidersInner(main);
  };
  /* per-provider actions */
  main.querySelectorAll('.provider').forEach(el => {
    const id = el.dataset.id;
    el.querySelector('.prov-head').onclick = e => {
      if (e.target.closest('button')) return;
      el.classList.toggle('collapsed');
      const set = new Set(UI_PREFS.collapsed || []);
      if (el.classList.contains('collapsed')) set.add(id); else set.delete(id);
      UI_PREFS.collapsed = [...set]; savePrefs();
    };
    el.querySelectorAll('[data-act]').forEach(b => {
      b.onclick = async () => {
        const act = b.dataset.act;
        if (act === 'edit') openProviderModal(provs.find(p => p.id === id));
        else if (act === 'test') await testProvider(id, b);
        else if (act === 'testkeys') await testProviderKeys(id, b);
        else if (act === 'del') {
          const p = provs.find(x => x.id === id);
          if (await confirmDialog({ text: esc(t('prov.confirmDel', { name: p.name })) })) {
            try { await api('/providers/' + id, 'DELETE'); toastDone(t('prov.deleted')); renderProvidersInner(main); renderChrome(); } catch { toastErr(); }
          }
        }
      };
    });
  });
  applyFilter();
}
function providerSection(p, open, idx) {
  const activeKeys = (p.keys || []).filter(k => k.enabled !== false);
  const dotCls = statusDotCls(p.status);
  return `
  <div class="provider ${open ? '' : 'collapsed'}" data-id="${p.id}" style="animation-delay:${Math.min(idx * 40, 320)}ms">
    <div class="prov-head">
      <span class="prov-chev">${icon('chevron',16)}</span>
      <span class="provider-mark" style="color:${(PRESETS[p.preset] || PRESETS.custom).color}">${mark(p.preset, 23)}</span>
      <div class="prov-info">
        <div class="prov-line">
          <span class="status-dot ${dotCls}" title="${esc(t('prov.' + (p.status === 'warn' ? 'testWarn' : p.status === 'valid' ? 'testOk' : p.status === 'invalid' ? 'testBad' : 'untested')))}"></span>
          <span class="provider-name">${esc(p.name)}</span>
          ${p.enabled ? '' : `<span class="badge idle">${esc(t('common.disabled'))}</span>`}
          <span class="pm-badge">${icon('key2',10)} ${esc(t('prov.keyCount', { n: activeKeys.length }))}</span>
          <span class="pm-badge">${icon('model',10)} ${esc(t('prov.modelCount', { n: (p.models || []).length }))}</span>
          ${p.latencyMs ? `<span class="pm-badge">${icon('zap',10)} ${p.latencyMs}ms</span>` : ''}
        </div>
        <div class="prov-line"><span class="provider-url">${icon('globe',11)}<span class="pu-txt">${esc(p.baseUrl)}</span></span></div>
      </div>
      <div class="prov-acts">
        <button class="kr-btn" data-act="test" title="${esc(t('prov.test'))}">${icon('zap',13)}</button>
        <button class="kr-btn" data-act="testkeys" title="${esc(t('prov.testKeys'))}">${icon('shield',13)}</button>
        <button class="kr-btn" data-act="edit" title="${esc(t('actions.edit'))}">${icon('pencil',13)}</button>
        <button class="kr-btn danger" data-act="del" title="${esc(t('actions.delete'))}">${icon('trash',13)}</button>
      </div>
    </div>
    <div class="keys-wrap"><div class="keys-inner">
      ${activeKeys.map(k => `
        <div class="keyrow">
          <div class="kr-main">
            <span class="status-dot ${statusDotCls(k.status)}"></span>
            <span class="kr-label">${esc(k.label || (PRESETS[p.preset] || {}).name || 'Key')}</span>
            ${k.accountId ? `<span class="kr-secret" dir="ltr" title="${esc(k.accountId)}">${esc(k.accountId.slice(0, 6) + '…' + k.accountId.slice(-4))}</span>` : ''}
            <span class="kr-secret">${esc(k.value.slice(0, 6) + '••••••••' + k.value.slice(-4))}</span>
            ${k.rpmLimit ? `<span class="pm-badge" title="${esc(t('prov.rpmLimit'))}">${icon('gauge',10)} ${k.rpmLimit}/m</span>` : ''}
            ${(k.usedRequests || 0) > 0 ? `<span class="pm-badge" title="${esc(t('prov.keyUsage'))}">${icon('chart',10)} ${fmtNum(k.usedRequests)} ${esc(t('unit.req'))} · ${fmtNum(k.usedTokens || 0)} ${esc(t('unit.tok'))}</span>` : ''}
            ${k.status === 'invalid' ? `<span class="badge bad">${esc(t('st.invalid'))}</span>` : ''}
            ${k.lastLatency ? `<span class="kr-lat">${icon('zap',10)} ${k.lastLatency}ms</span>` : ''}
          </div>
        </div>`).join('') || `<div style="padding:10px;color:var(--text3);font-size:.78rem">${esc(t('prov.noKeys'))}</div>`}
      ${(p.notes || '') ? `<div class="kr-note">${icon('info',12)} ${esc(p.notes)}</div>` : ''}
      ${Object.keys(p.modelMapping || {}).length ? `
        <div class="kr-note">${icon('exchange',12)} ${esc(t('prov.mapping'))}: <span class="mono ltr">${esc(Object.entries(p.modelMapping).map(([a, b]) => a + '→' + b).join(' · ')).slice(0, 300)}</span></div>` : ''}
    </div></div>
  </div>`;
}

async function testProvider(id, btn) {
  const p = STATE.providers.find(x => x.id === id);
  if (!p) return null;
  if (btn) btn.classList.add('testing');
  try {
    const j = await api('/providers/' + id + '/test', 'POST', { saveModels: false });
    const r = j.result;
    if (r.status === 'valid') toastDone(t('prov.testOk', { ms: r.latency }));
    else if (r.status === 'invalid') toast(t('prov.testBad') + (r.error ? ' — ' + r.error : ''), { type: 'bad', icon: 'x' });
    else if (r.status === 'warn') toast(t('prov.testWarn') + (r.error ? ' — ' + r.error : ''), { type: 'info', icon: 'alert' });
    else toast(t('prov.testErr') + (r.error ? ' — ' + r.error : ''), { type: 'bad', icon: 'alert' });
    await loadProviders();
    renderProvidersInner($('#main'));
    renderChrome();
    return r;
  } catch { toastErr(); return null; }
  finally { if (btn) btn.classList.remove('testing'); }
}
/* per-key health test ("تست گیرنده فعال بودن کلید") */
async function testProviderKeys(id, btn) {
  const p = STATE.providers.find(x => x.id === id);
  if (!p) return null;
  if (btn) btn.classList.add('testing');
  try {
    const j = await api('/providers/' + id + '/test-keys', 'POST', {});
    const res = j.keyResults || [];
    const okN = res.filter(k => k.status === 'valid').length;
    const badN = res.filter(k => k.status === 'invalid' || k.status === 'error').length;
    if (badN === 0) toastDone(t('prov.testKeysOk', { ok: okN }));
    else toast(t('prov.testKeysDone', { ok: okN, bad: badN }), { type: badN && !okN ? 'bad' : 'info', icon: badN && !okN ? 'alert' : 'check' });
    await loadProviders();
    if (RT.view === 'providers') renderProvidersInner($('#main'));
    renderChrome();
    return j;
  } catch { toastErr(); return null; }
  finally { if (btn) btn.classList.remove('testing'); }
}
async function testAllProviders() {
  const n = STATE.providers.length;
  if (!n) { toastErr(t('dash.empty.sub')); return; }
  const el = toast(t('prov.testAllRun', { n }), { type: 'info', icon: 'zap', timeout: 0 });
  try {
    const j = await api('/providers/test-all', 'POST', {});
    let ok = 0, bad = 0, okKeys = 0, badKeys = 0;
    for (const r of j.results || []) {
      if (r.status === 'disabled') continue;
      if (r.status === 'valid' || r.status === 'warn') ok++; else bad++;
      for (const k of (r.keyResults || [])) { if (k.status === 'valid') okKeys++; else badKeys++; }
    }
    el.remove();
    toast(t('prov.testAllDone', { ok, bad }) + ' — ' + t('prov.testAllKeys', { ok: okKeys, bad: badKeys }), { type: badKeys && !okKeys ? 'bad' : 'ok', icon: badKeys && !okKeys ? 'alert' : 'check', timeout: 4600 });
    await loadProviders();
    if (RT.view === 'providers') renderProvidersInner($('#main')); else setView(RT.view);
    renderChrome();
  } catch { el.remove(); toastErr(); }
}

/* ---------- provider modal ---------- */
function openProviderModal(p) {
  const isNew = !p;
  const preset = p ? p.preset : 'openai';
  const mappingStr = p ? JSON.stringify(p.modelMapping || {}, null, 1) : '';
  const html = `
    <div class="modal-head">
      <span class="mh-ic">${icon('layers',18)}</span>
      <div><div class="modal-title">${esc(isNew ? t('prov.new') : t('prov.edit'))}</div><div class="modal-sub">${esc(t('prov.sub') || '')}</div></div>
      <button class="icon-btn modal-x">${icon('x',14)}</button>
    </div>
    <div class="modal-body">
      <div class="preset-grid" id="presetGrid" style="max-height:190px;overflow-y:auto">
        ${Object.entries(PRESETS).map(([id, pr]) => `
          <button class="preset-tile ${id === preset ? 'on' : ''}" data-preset="${id}" title="${pr.docs}" style="${id === preset ? '' : ''}">
            <span style="color:${pr.color};display:grid;place-items:center">${mark(id,19)}</span>${esc(pr.name)}
          </button>`).join('')}
      </div>
      <div class="form-group">
        <label class="field-label">${icon('globe',13)} ${esc(t('prov.preset'))}</label>
        <select class="input" id="pmType">
          <option value="openai" ${(p ? p.type : 'openai') === 'openai' ? 'selected' : ''}>OpenAI-compatible (OpenAI, Groq, DeepSeek, OpenRouter, …)</option>
          <option value="anthropic" ${(p && p.type) === 'anthropic' ? 'selected' : ''}>Anthropic Messages</option>
          <option value="gemini" ${(p && p.type) === 'gemini' ? 'selected' : ''}>Google Gemini native</option>
          <option value="workers" ${(p && p.type) === 'workers' ? 'selected' : ''}>${esc(t('prov.typeWorkers'))}</option>
          <option value="cfapi" ${(p && p.type) === 'cfapi' ? 'selected' : ''}>${esc(t('prov.typeCfapi'))}</option>
        </select>
      </div>
      <div class="form-row">
        <div class="form-group">
          <label class="field-label">${icon('pencil',13)} ${esc(t('prov.name'))}</label>
          <input class="input" id="pmName" placeholder="${esc(t('prov.namePh'))}" value="${esc(p ? p.name : '')}" />
        </div>
        <div class="form-group">
          <label class="field-label">${icon('globe',13)} ${esc(t('prov.baseUrl'))}</label>
          <input class="input mono" id="pmBase" dir="ltr" placeholder="${esc(t('prov.baseUrlPh'))}" value="${esc(p ? p.baseUrl : '')}" />
          <div class="field-hint">${esc(t('prov.baseUrlHint'))}</div>
        </div>
      </div>
      <div class="form-group">
        <label class="field-label">${icon('keys',13)} ${esc(t('prov.keys'))}</label>
        <textarea class="input mono" id="pmKeys" dir="ltr" placeholder="${esc(t('prov.keysPh'))}">${esc(p ? p.keys.map(k => (p.type === 'cfapi' ? [k.accountId || '', k.value, k.label || ''].join('|').replace(/\|+$/, '') : k.value)).join('\n') : '')}</textarea>
        <div class="field-hint" id="pmKeysHint">${esc(t('prov.keysHint'))}</div>
      </div>
      <div class="form-group">
        <label class="field-label" style="justify-content:space-between">
          <span style="display:inline-flex;align-items:center;gap:6px">${icon('model',13)} ${esc(t('prov.models'))}</span>
          <button class="btn sm" type="button" id="pmFetch">${icon('refresh',13)} ${esc(t('prov.fetch'))}</button>
        </label>
        <textarea class="input mono" id="pmModels" dir="ltr" placeholder="${esc(t('prov.modelsPh'))}">${esc(p ? (p.models || []).join('\n') : '')}</textarea>
        <div class="field-hint">${esc(t('prov.modelsHint'))}</div>
      </div>
      <div class="form-group">
        <label class="field-label">${icon('exchange',13)} ${esc(t('prov.mapping'))}</label>
        <textarea class="input mono" id="pmMapping" dir="ltr" placeholder="${esc(t('prov.mappingPh'))}" style="min-height:60px">${esc(mappingStr)}</textarea>
        <div class="field-hint">${esc(t('prov.mappingHint'))}</div>
      </div>
      <div class="form-row3">
        <div class="form-group">
          <label class="field-label">${icon('percent',13)} ${esc(t('prov.weight'))}</label>
          <input class="input mono" type="number" id="pmWeight" min="1" max="100" value="${p ? p.weight : 10}" />
        </div>
        <div class="form-group">
          <label class="field-label">${icon('zap',13)} ${esc(t('prov.priority'))}</label>
          <input class="input mono" type="number" id="pmPriority" min="0" max="100" value="${p ? p.priority : 0}" />
        </div>
        <div class="form-group" style="display:flex;align-items:flex-end;padding-bottom:8px">
          <label class="check-row"><input type="checkbox" id="pmEnabled" ${!p || p.enabled ? 'checked' : ''} /> ${esc(t('prov.enabled'))}</label>
        </div>
      </div>
      <div class="form-group">
        <label class="field-label">${icon('info',13)} ${esc(t('prov.notes'))}</label>
        <input class="input" id="pmNotes" value="${esc(p ? p.notes : '')}" />
      </div>
    </div>
    <div class="modal-acts">
      <button class="btn" id="pmCancel">${icon('x',14)} ${esc(t('actions.cancel'))}</button>
      <button class="btn primary" id="pmSave">${icon('check',14)} ${esc(t('actions.save'))}</button>
    </div>`;
  const bd = openModal(html, true);

  const syncTypeHints = (typeChanged) => {
    const ty = bd.querySelector('#pmType').value;
    const hint = bd.querySelector('#pmKeysHint');
    const keysEl = bd.querySelector('#pmKeys');
    const baseEl = bd.querySelector('#pmBase');
    if (typeChanged) {
      const cur = baseEl.value.trim();
      const presetBases = new Set(Object.values(PRESETS).map(x => x.baseUrl));
      if (ty === 'cfapi' && (!cur || presetBases.has(cur))) baseEl.value = PRESETS.cfapi.baseUrl;
      else if (ty !== 'cfapi' && cur === PRESETS.cfapi.baseUrl) baseEl.value = PRESETS.openai.baseUrl;
    }
    if (ty === 'cfapi') {
      keysEl.placeholder = 'accountId|apiToken|label\naccountId|apiToken|label';
      hint.textContent = t('prov.cfKeysHint');
    } else {
      keysEl.placeholder = t('prov.keysPh');
      hint.textContent = t('prov.keysHint');
    }
  };
  const sel = id => {
    const pr = PRESETS[id];
    bd.querySelectorAll('.preset-tile').forEach(x => x.classList.toggle('on', x.dataset.preset === id));
    if (bd.querySelector('#pmBase').value === '' || isNew) {
      bd.querySelector('#pmBase').value = pr.baseUrl;
      bd.querySelector('#pmType').value = pr.type;
    }
    if (!bd.querySelector('#pmName').value) bd.querySelector('#pmName').value = pr.name;
    syncTypeHints();
  };
  bd.querySelectorAll('.preset-tile').forEach(b => b.onclick = () => sel(b.dataset.preset));
  bd.querySelector('#pmType').onchange = () => syncTypeHints(true);
  if (isNew) sel('openai'); else syncTypeHints();
  bd.querySelector('#pmCancel').onclick = closeModal;
  bd.querySelector('#pmFetch').onclick = async () => {
    const btn = bd.querySelector('#pmFetch');
    btn.disabled = true;
    try {
      const ty = bd.querySelector('#pmType').value;
      const firstLine = (bd.querySelector('#pmKeys').value.split('\n')[0] || '').trim();
      let key = firstLine, accountId = '';
      if (ty === 'cfapi') {
        const parts = firstLine.split('|').map(s => s.trim());
        accountId = parts[0] || ''; key = parts[1] || '';
      }
      const j = await api('/providers/fetch-models-preview', 'POST', { baseUrl: bd.querySelector('#pmBase').value, type: ty, key, accountId });
      if (j.models && j.models.length) { bd.querySelector('#pmModels').value = j.models.join('\n'); toastDone(j.models.length + ' ' + t('common.model')); }
      else {
        /* show exactly what was called so a wrong Base URL is easy to spot */
        const parts = [t('prov.fetchFail')];
        if (j.httpStatus) parts.push('HTTP ' + j.httpStatus);
        if (j.error) parts.push(j.error);
        if (j.url) parts.push('→ ' + j.url);
        toast(parts.join(' — '), { type: 'bad', icon: 'alert' });
      }
    } catch (e) { toastErr(e.data && e.data.error === 'base_url_invalid' ? t('prov.err.baseUrl') : undefined); }
    finally { btn.disabled = false; }
  };
  bd.querySelector('#pmSave').onclick = async () => {
    const payload = {
      name: bd.querySelector('#pmName').value.trim() || 'Provider',
      preset: (bd.querySelector('.preset-tile.on') || {}).dataset ? bd.querySelector('.preset-tile.on').dataset.preset : 'custom',
      type: bd.querySelector('#pmType').value,
      baseUrl: bd.querySelector('#pmBase').value.trim(),
      keys: bd.querySelector('#pmKeys').value,
      models: bd.querySelector('#pmModels').value,
      modelMapping: jsonOr(bd.querySelector('#pmMapping').value, {}),
      weight: +bd.querySelector('#pmWeight').value || 10,
      priority: +bd.querySelector('#pmPriority').value || 0,
      enabled: bd.querySelector('#pmEnabled').checked,
      notes: bd.querySelector('#pmNotes').value,
    };
    if (payload.type === 'workers') { payload.baseUrl = 'https://workers.ai'; payload.keys = 'cf-ai-binding'; }
    else if (payload.type === 'cfapi') {
      if (!payload.baseUrl) payload.baseUrl = 'https://api.cloudflare.com/client/v4';
      if (!/^https?:\/\//i.test(payload.baseUrl)) { toastErr(t('prov.err.baseUrl')); return; }
      if (!payload.keys.trim()) { toastErr(t('prov.err.keys')); return; }
    }
    else {
      if (!/^https?:\/\//i.test(payload.baseUrl)) { toastErr(t('prov.err.baseUrl')); return; }
      if (!payload.keys.trim()) { toastErr(t('prov.err.keys')); return; }
    }
    try {
      if (isNew) await api('/providers', 'POST', payload);
      else await api('/providers/' + p.id, 'PUT', payload);
      closeModal(); toastDone(t('prov.saved'));
      await loadProviders(); renderChrome();
      if (RT.view === 'providers') renderProvidersInner($('#main')); else setView(RT.view);
    } catch (e) {
      const code = e.data && e.data.error;
      toastErr(code === 'no_keys' ? t('prov.err.keys') : code === 'account_id_required' ? t('prov.err.accountId') : undefined);
    }
  };
}
function jsonOr(str, dflt) { try { const v = JSON.parse(str); return v || dflt; } catch { return dflt; } }

/* ==================== MODELS ==================== */
/* capability labels + colors (mirrors the server taxonomy) */
const CAP_META = {
  chat: 'cap.chat', vision: 'cap.vision', reasoning: 'cap.reasoning', code: 'cap.code',
  websearch: 'cap.websearch', stt: 'cap.stt', tts: 'cap.tts', audiochat: 'cap.audiochat',
  embed: 'cap.embed', rerank: 'cap.rerank', imagegen: 'cap.imagegen', video: 'cap.video', moderation: 'cap.moderation',
};
const CAP_GROUP_ORDER = ['chat', 'vision', 'reasoning', 'code', 'websearch', 'audiochat', 'stt', 'tts', 'embed', 'imagegen', 'video', 'rerank', 'moderation'];
const CAP_CLS = {
  vision: 'cv', reasoning: 'cr', code: 'cc', websearch: 'cw', audiochat: 'ca', stt: 'ca', tts: 'ca',
  embed: 'ce', rerank: 'ce', imagegen: 'ci', video: 'ci', moderation: 'cm', chat: 'ce',
};
function capPills(caps, skipChat) {
  const list = (caps || []).filter(c => !(skipChat && c === 'chat'));
  if (!list.length && !skipChat) return '';
  return `<span class="capset">${list.map(c => `<i class="cpill ${CAP_CLS[c] || 'ce'}">${esc(t(CAP_META[c] || c))}</i>`).join('')}</span>`;
}
function smartBadge(note) {
  if (!note) return '';
  return ` <span class="badge smart" title="${esc(note)}">${icon('sparkle',11)}</span>`;
}

async function renderModels(main) {
  main.innerHTML = `<div class="view">${viewHead('model', 'nav.models', 'models.sub')}${esc(t('common.loading'))}</div>`;
  let j;
  try { j = await api('/models'); } catch { return; }
  STATE.models = j.models || [];
  STATE.overrides = j.overrides || {};
  const draw = (q) => {
    const cap = STATE.modelsCap || '';
    let list = STATE.models.filter(m => !q || m.name.toLowerCase().includes(q.toLowerCase()));
    if (cap) list = list.filter(m => (m.caps || []).includes(cap));
    /* capability chips with live counts */
    const counts = {};
    for (const m of STATE.models) for (const c of (m.caps || [])) counts[c] = (counts[c] || 0) + 1;
    const chips = [''].concat(CAP_GROUP_ORDER.filter(c => counts[c])).map(c =>
      `<button class="capchip ${(c ? STATE.modelsCap === c : !STATE.modelsCap) ? 'on' : ''}" data-cap="${c}">${esc(c ? t(CAP_META[c] || c) : t('common.all'))}<span class="c">${fmtNum(c ? counts[c] : STATE.models.length)}</span></button>`).join('');
    main.innerHTML = `
    <div class="view">
      ${viewHead('model', 'nav.models', 'models.sub', `<span class="badge acc">${esc(t('models.total', { n: STATE.models.length }))}</span>`)}
      <div class="keys-toolbar">
        <div class="searchbox" style="max-width:420px;flex:0 1 auto">
          <span class="search-ic">${icon('search',16)}</span>
          <input id="modelsQ" placeholder="${esc(t('models.search'))}" value="${esc(q || '')}" />
        </div>
        <div class="capchips" id="modelsChips">${chips}</div>
      </div>
      <div class="panel"><div class="panel-body" style="padding:0">
        ${list.length ? `<div class="table-wrap"><table class="tbl">
          <thead><tr><th>${esc(t('models.name'))}</th><th>${esc(t('models.caps'))}</th><th>${esc(t('models.channels'))}</th><th>${esc(t('models.pricingIn'))}</th><th>${esc(t('models.pricingOut'))}</th><th></th></tr></thead>
          <tbody>${list.map(m => `<tr data-model="${esc(m.name)}">
            <td class="td-mono td-strong">${esc(m.name)}</td>
            <td>${capPills(m.caps, true)}</td>
            <td>${m.channels.map(c => `<span class="chip" style="height:24px;font-size:.66rem;cursor:default" title="${esc(c.name)}">${esc(c.name.slice(0, 14))}</span>`).join(' ')}</td>
            <td class="num">$${m.pricing ? fmtCost(m.pricing.in, 2) : '—'}</td>
            <td class="num">$${m.pricing ? fmtCost(m.pricing.out, 2) : '—'}</td>
            <td class="td-actions"><button class="kr-btn" data-price="${esc(m.name)}" title="${esc(t('models.setDefault'))}">${icon('wallet',13)}</button></td>
          </tr>`).join('')}</tbody>
        </table></div>` : `<div style="padding:26px;text-align:center;color:var(--text3)">${esc(t('models.none'))}</div>`}
      </div></div>
    </div>`;
    const qEl = main.querySelector('#modelsQ');
    qEl.oninput = debounce(() => draw(qEl.value.trim()), 200);
    main.querySelectorAll('[data-price]').forEach(b => b.onclick = () => openPricingModal(b.dataset.price));
    main.querySelectorAll('#modelsChips [data-cap]').forEach(b => b.onclick = () => {
      STATE.modelsCap = b.dataset.cap || '';
      draw(q);
    });
  };
  draw('');
}
function openPricingModal(model) {
  const m = STATE.models.find(x => x.name === model);
  const cur = (m && m.pricing) || { in: 0, out: 0 };
  const isCustom = !!(STATE.overrides && STATE.overrides[model.toLowerCase()]);
  const html = `
    <div class="modal-head">
      <span class="mh-ic">${icon('wallet',18)}</span>
      <div><div class="modal-title mono">${esc(model)}</div><div class="modal-sub">${esc(t('models.custom'))}${isCustom ? ' ✓' : ''}</div></div>
      <button class="icon-btn modal-x">${icon('x',14)}</button>
    </div>
    <div class="modal-body">
      <div class="form-row">
        <div class="form-group">
          <label class="field-label">${esc(t('models.pricingIn'))}</label>
          <input class="input mono" type="number" step="0.01" min="0" id="prIn" value="${cur.in || 0}" dir="ltr" />
        </div>
        <div class="form-group">
          <label class="field-label">${esc(t('models.pricingOut'))}</label>
          <input class="input mono" type="number" step="0.01" min="0" id="prOut" value="${cur.out || 0}" dir="ltr" />
        </div>
      </div>
      <div class="field-hint">USD / 1M tokens — ${esc(t('models.custom'))}</div>
    </div>
    <div class="modal-acts">
      ${isCustom ? `<button class="btn danger" id="prReset">${icon('off',14)} ${esc(t('models.reset'))}</button>` : ''}
      <button class="btn" id="prCancel">${icon('x',14)} ${esc(t('actions.cancel'))}</button>
      <button class="btn primary" id="prSave">${icon('check',14)} ${esc(t('models.setDefault'))}</button>
    </div>`;
  const bd = openModal(html);
  bd.querySelector('#prCancel').onclick = closeModal;
  const rs = bd.querySelector('#prReset');
  if (rs) rs.onclick = async () => {
    try { await api('/models/pricing', 'PUT', { model, reset: true }); closeModal(); toastDone(t('models.resetOk')); renderModels($('#main')); } catch { toastErr(); }
  };
  bd.querySelector('#prSave').onclick = async () => {
    try {
      await api('/models/pricing', 'PUT', { model, in: +bd.querySelector('#prIn').value || 0, out: +bd.querySelector('#prOut').value || 0 });
      closeModal(); toastDone(t('models.saved')); renderModels($('#main'));
    } catch { toastErr(); }
  };
}

/* ==================== API KEYS ==================== */
async function renderKeys(main) {
  main.innerHTML = `<div class="view">${viewHead('keys', 'nav.keys', 'keys.sub')}${esc(t('common.loading'))}</div>`;
  try { await loadKeys(); } catch { return; }
  const keys = STATE.keys;
  main.innerHTML = `
  <div class="view">
    ${viewHead('keys', 'nav.keys', 'keys.sub', `
      <button class="btn primary" id="keyAdd">${icon('plus',15)} ${esc(t('keys.new'))}</button>`)}
    ${keys.length ? keys.map((k, i) => keySection(k, i)).join('')
      : emptyState('keys', t('keys.empty.title'), t('keys.empty.sub'), `<button class="btn primary" id="keyEmptyAdd">${icon('plus',15)} ${esc(t('keys.new'))}</button>`)}
  </div>`;
  const add = () => openKeyModal();
  main.querySelector('#keyAdd').onclick = add;
  const eadd = main.querySelector('#keyEmptyAdd');
  if (eadd) eadd.onclick = add;
  /* accordion toggle for key cards */
  main.querySelectorAll('.provider[data-key]').forEach(el => {
    el.querySelector('.prov-head').onclick = e => {
      if (e.target.closest('button')) return;
      el.classList.toggle('collapsed');
      const set = new Set(UI_PREFS.collapsed || []);
      const kid = 'k' + el.dataset.key;
      if (el.classList.contains('collapsed')) set.add(kid); else set.delete(kid);
      UI_PREFS.collapsed = [...set]; savePrefs();
    };
  });
  main.querySelectorAll('[data-kact]').forEach(b => {
    b.onclick = async () => {
      const id = b.closest('[data-key]').dataset.key;
      const k = keys.find(x => x.id === id);
      const act = b.dataset.kact;
      if (act === 'edit') openKeyModal(k);
      else if (act === 'reveal') {
        const sec = b.closest('.kr-main').querySelector('.kr-secret');
        sec.textContent = k.key;
        sec.classList.add('revealed');
        b.innerHTML = icon('off', 13);
        b.dataset.kact = 'hide';
      } else if (act === 'hide') {
        const sec = b.closest('.kr-main').querySelector('.kr-secret');
        sec.textContent = k.key.slice(0, 7) + '••••••••' + k.key.slice(-4);
        sec.classList.remove('revealed');
        b.innerHTML = icon('eye', 13);
        b.dataset.kact = 'reveal';
      } else if (act === 'copy') {
        if (await copyText(k.key)) { b.classList.add('copied'); toastDone(t('keys.copied')); setTimeout(() => b.classList.remove('copied'), 900); }
      } else if (act === 'curl') {
        const curl = `curl "${location.origin}/v1/chat/completions" \\\n  -H "Authorization: Bearer ${k.key}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"model":"MODEL_NAME","messages":[{"role":"user","content":"Hello"}]}'`;
        if (await copyText(curl)) toastDone(t('copy.curl'));
      } else if (act === 'env') {
        const env = `OPENAI_API_KEY=${k.key}\nOPENAI_BASE_URL=${location.origin}/v1`;
        if (await copyText(env)) toastDone(t('copy.env'));
      } else if (act === 'regen') {
        if (await confirmDialog({ text: esc(t('keys.confirmRegen')) })) {
          try { const j = await api('/keys/' + id + '/regenerate', 'POST', {}); showKeyCreated(j.key); await loadKeys(); renderKeys(main); renderChrome(); } catch { toastErr(); }
        }
      } else if (act === 'reset') {
        try { await api('/keys/' + id + '/reset-usage', 'POST', {}); toastDone(t('set.reset.done')); await loadKeys(); renderKeys(main); } catch { toastErr(); }
      } else if (act === 'del') {
        if (await confirmDialog({ text: esc(t('keys.confirmDel', { name: k.name })) })) {
          try { await api('/keys/' + id, 'DELETE'); toastDone(t('keys.deleted')); await loadKeys(); renderKeys(main); renderChrome(); } catch { toastErr(); }
        }
      } else if (act === 'toggle') {
        try { await api('/keys/' + id, 'PUT', { enabled: !k.enabled }); await loadKeys(); renderKeys(main); renderChrome(); } catch { toastErr(); }
      }
    };
  });
}
function usageBarHTML(k) {
  const rows = [];
  const bar = (used, limit, label, unit) => {
    if (!limit) return '';
    const p = Math.min(100, Math.round(used / limit * 100));
    const cls = p >= 95 ? 'bad' : p >= 80 ? 'warn' : 'ok';
    rows.push(p);
    return `<div class="usage-row">
      <span class="ur-ic">${icon(unit === 'usd' ? 'wallet' : unit === 'tok' ? 'model' : 'zap', 13)}</span>
      <div class="usage-bar ${cls}"><i style="width:${Math.max(3, p)}%"></i></div>
      <span class="ur-txt"><b>${p}%</b> · ${esc(label)}</span>
    </div>`;
  };
  const inner =
    bar(k.usedUsd, k.quotaUsd, t('keys.usageCost', { used: fmtCost(k.usedUsd), limit: fmtCost(k.quotaUsd) }), 'usd') +
    bar(k.usedTokens, k.quotaTokens, t('keys.usageTokens', { used: fmtNum(k.usedTokens), limit: fmtNum(k.quotaTokens) }), 'tok') +
    bar(k.usedRequests, k.quotaRequests, t('keys.usageReqs', { used: fmtNum(k.usedRequests), limit: fmtNum(k.quotaRequests) }), 'req');
  return inner || `<div class="usage-row"><span class="ur-ic">${icon('zap',13)}</span><span class="ur-txt">${esc(t('keys.requestsUsed', { n: fmtNum(k.usedRequests) }))} · ${esc(t('keys.unlimited'))}</span></div>`;
}
function keySection(k, i) {
  const expired = k.expiresAt && new Date(k.expiresAt + (String(k.expiresAt).length === 10 ? 'T23:59:59' : '')).getTime() < Date.now();
  return `
  <div class="provider ${UI_PREFS.collapsed && UI_PREFS.collapsed.includes('k' + k.id) ? 'collapsed' : ''}" data-key="${k.id}" style="animation-delay:${Math.min(i * 40, 320)}ms">
    <div class="prov-head">
      <span class="prov-chev">${icon('chevron',16)}</span>
      <span class="provider-mark">${mark('custom', 23)}</span>
      <div class="prov-info">
        <div class="prov-line">
          <span class="status-dot ${expired ? 'invalid' : k.enabled ? 'valid' : 'unknown'}"></span>
          <span class="provider-name">${esc(k.name)}</span>
          ${expired ? `<span class="badge bad">${esc(t('common.expired'))}</span>` : ''}
          ${!k.enabled ? `<span class="badge idle">${esc(t('common.disabled'))}</span>` : ''}
          ${k.rpmLimit ? `<span class="pm-badge">${k.rpmLimit} RPM</span>` : ''}
          ${(k.allowedModels || []).length ? `<span class="pm-badge">${icon('filter',10)} ${(k.allowedModels || []).length} ${esc(t('models.name'))}</span>` : ''}
        </div>
        <div class="prov-line"><span class="provider-url mono">${esc(k.key.slice(0, 10) + '••••••' + k.key.slice(-4))}</span>
          <span class="pm-badge">${icon('activity',10)} ${esc(t('keys.lastUsed'))}: ${esc(k.lastUsedAt ? relTime(k.lastUsedAt) : t('keys.never'))}</span>
        </div>
      </div>
      <div class="prov-acts">
        <button class="kr-btn ${k.enabled ? '' : ''}" data-kact="toggle" title="${esc(k.enabled ? t('actions.disable') : t('actions.enable'))}">${icon(k.enabled ? 'check' : 'off',13)}</button>
        <button class="kr-btn" data-kact="copy" title="${esc(t('actions.copy'))}">${icon('copy',13)}</button>
        <button class="kr-btn" data-kact="edit" title="${esc(t('actions.edit'))}">${icon('pencil',13)}</button>
        <button class="kr-btn danger" data-kact="del" title="${esc(t('actions.delete'))}">${icon('trash',13)}</button>
      </div>
    </div>
    <div class="keys-wrap"><div class="keys-inner">
      <div class="keyrow" style="background:var(--paper)">
        <div class="kr-main">
          <span class="status-dot ${k.enabled ? 'valid' : 'unknown'}"></span>
          <span class="kr-label">sk-gp</span>
          <span class="kr-secret">${esc(k.key.slice(0, 7) + '••••••••' + k.key.slice(-4))}</span>
          <button class="kr-btn" data-kact="reveal" title="${esc(t('keys.reveal'))}">${icon('eye',13)}</button>
          <button class="kr-btn" data-kact="env" title="${esc(t('keys.copyEnv'))}">${icon('terminal',13)}</button>
          <button class="kr-btn" data-kact="curl" title="${esc(t('keys.copyCurl'))}">${icon('command',13)}</button>
        </div>
      </div>
      ${usageBarHTML(k)}
      ${(k.allowedModels || []).length ? `<div class="kr-note">${icon('filter',12)} ${esc((k.allowedModels || []).join(' · '))}</div>` : ''}
      ${k.expiresAt ? `<div class="kr-note">${icon('calendar',12)} ${esc(fmtDate(k.expiresAt))}</div>` : ''}
      ${k.note ? `<div class="kr-note">${icon('info',12)} ${esc(k.note)}</div>` : ''}
      <div class="kc-acts">
        <button class="btn sm" data-kact="regen">${icon('refresh',13)} ${esc(t('keys.regenerate'))}</button>
        <button class="btn sm" data-kact="reset">${icon('gauge',13)} ${esc(t('keys.resetUsage'))}</button>
      </div>
    </div></div>
  </div>`;
}
function openKeyModal(k) {
  const isNew = !k;
  const html = `
    <div class="modal-head">
      <span class="mh-ic">${icon('keys',18)}</span>
      <div><div class="modal-title">${esc(isNew ? t('keys.new') : t('keys.edit'))}</div><div class="modal-sub">${esc(t('keys.sub'))}</div></div>
      <button class="icon-btn modal-x">${icon('x',14)}</button>
    </div>
    <div class="modal-body">
      <div class="form-group">
        <label class="field-label">${esc(t('keys.name'))} *</label>
        <input class="input" id="kmName" placeholder="${esc(t('keys.namePh'))}" value="${esc(k ? k.name : '')}" />
      </div>
      <div class="form-row">
        <div class="form-group">
          <label class="field-label">${esc(t('keys.quotaUsd'))} (0 = ${esc(t('keys.unlimited'))})</label>
          <input class="input mono" type="number" min="0" step="0.5" id="kmQuotaUsd" value="${k ? k.quotaUsd : 0}" dir="ltr" />
        </div>
        <div class="form-group">
          <label class="field-label">${esc(t('keys.rpm'))} (0 = ${esc(t('keys.unlimited'))})</label>
          <input class="input mono" type="number" min="0" id="kmRpm" value="${k ? k.rpmLimit : 0}" dir="ltr" />
        </div>
      </div>
      <div class="form-row">
        <div class="form-group">
          <label class="field-label">${esc(t('keys.quotaTokens'))} (0 = ${esc(t('keys.unlimited'))})</label>
          <input class="input mono" type="number" min="0" id="kmQuotaTok" value="${k ? k.quotaTokens : 0}" dir="ltr" />
        </div>
        <div class="form-group">
          <label class="field-label">${esc(t('keys.quotaRequests'))} (0 = ${esc(t('keys.unlimited'))})</label>
          <input class="input mono" type="number" min="0" id="kmQuotaReq" value="${k ? k.quotaRequests : 0}" dir="ltr" />
        </div>
      </div>
      <div class="form-row">
        <div class="form-group">
          <label class="field-label">${esc(t('keys.expires'))}</label>
          <input class="input mono" type="date" id="kmExpires" value="${k && k.expiresAt ? String(k.expiresAt).slice(0, 10) : ''}" dir="ltr" />
        </div>
        <div class="form-group" style="display:flex;align-items:flex-end;padding-bottom:8px">
          <label class="check-row"><input type="checkbox" id="kmEnabled" ${!k || k.enabled ? 'checked' : ''} /> ${esc(t('keys.enabled'))}</label>
        </div>
      </div>
      <div class="form-group">
        <label class="field-label">${esc(t('keys.allowed'))}</label>
        <textarea class="input mono" id="kmAllowed" dir="ltr" placeholder="${esc(t('keys.allowedPh'))}">${esc(k ? (k.allowedModels || []).join('\n') : '')}</textarea>
      </div>
      <div class="form-group">
        <label class="field-label">${esc(t('keys.note'))}</label>
        <input class="input" id="kmNote" value="${esc(k ? k.note : '')}" />
      </div>
    </div>
    <div class="modal-acts">
      <button class="btn" id="kmCancel">${icon('x',14)} ${esc(t('actions.cancel'))}</button>
      <button class="btn primary" id="kmSave">${icon('check',14)} ${esc(t('actions.save'))}</button>
    </div>`;
  const bd = openModal(html, true);
  bd.querySelector('#kmCancel').onclick = closeModal;
  bd.querySelector('#kmSave').onclick = async () => {
    const name = bd.querySelector('#kmName').value.trim();
    if (!name) { toastErr(t('keys.err.name')); return; }
    const payload = {
      name, quotaUsd: +bd.querySelector('#kmQuotaUsd').value || 0,
      rpmLimit: +bd.querySelector('#kmRpm').value || 0,
      quotaTokens: +bd.querySelector('#kmQuotaTok').value || 0,
      quotaRequests: +bd.querySelector('#kmQuotaReq').value || 0,
      expiresAt: bd.querySelector('#kmExpires').value || null,
      allowedModels: bd.querySelector('#kmAllowed').value,
      enabled: bd.querySelector('#kmEnabled').checked,
      note: bd.querySelector('#kmNote').value,
    };
    try {
      const j = await api('/keys' + (isNew ? '' : '/' + k.id), isNew ? 'POST' : 'PUT', payload);
      closeModal(); toastDone(t('keys.saved'));
      await loadKeys(); renderChrome();
      if (isNew && j.key) showKeyCreated(j.key);
      renderKeys($('#main'));
    } catch { toastErr(); }
  };
}
function showKeyCreated(k) {
  const html = `
    <div class="modal-head">
      <span class="mh-ic" style="color:var(--ok);border-color:var(--ok)">${icon('check',18)}</span>
      <div><div class="modal-title">${esc(t('keys.created_title'))}</div><div class="modal-sub">${esc(t('keys.created_sub'))}</div></div>
      <button class="icon-btn modal-x">${icon('x',14)}</button>
    </div>
    <div class="modal-body">
      <div class="kc-secret">
        <span class="ks-val revealed">${esc(k.key)}</span>
        <button class="ks-btn" id="kcCopy">${icon('copy',13)}</button>
      </div>
    </div>
    <div class="modal-acts">
      <button class="btn primary block" id="kcDone" style="width:100%">${icon('check',14)} ${esc(t('actions.close'))}</button>
    </div>`;
  const bd = openModal(html);
  bd.querySelector('#kcCopy').onclick = async () => { if (await copyText(k.key)) toastDone(t('keys.copied')); };
  bd.querySelector('#kcDone').onclick = closeModal;
}

/* ==================== COMBOS ==================== */
async function renderCombos(main) {
  main.innerHTML = `<div class="view">${viewHead('exchange', 'nav.combos', 'combo.sub', `<div class="top-actions"><button class="btn primary" id="comboAdd">${icon('plus',15)} ${esc(t('combo.new'))}</button></div>`)}${esc(t('common.loading'))}</div>`;
  let j;
  try { j = await api('/combos'); } catch { return; }
  const combos = j.combos || [];
  main.innerHTML = `
  <div class="view">
    ${viewHead('exchange', 'nav.combos', 'combo.sub', `<div class="top-actions"><button class="btn primary" id="comboAdd">${icon('plus',15)} ${esc(t('combo.new'))}</button></div>`)}
    <div class="kr-note" style="margin-bottom:12px">${icon('info',12)} ${esc(t('combo.hint'))}</div>
    ${combos.length ? `<div class="panel"><div class="panel-body" style="padding:0"><div class="table-wrap"><table class="tbl">
      <thead><tr><th>${esc(t('combo.name'))}</th><th>${esc(t('combo.models'))}</th><th>${esc(t('combo.strategy'))}</th><th>${esc(t('common.status'))}</th><th></th></tr></thead>
      <tbody>${combos.map(c => `<tr>
        <td class="td-strong">${esc(c.name)}<div class="td-mono" style="font-size:.68rem;color:var(--text3)" dir="ltr">combo:${esc(c.name)}</div></td>
        <td>${(c.models || []).map(m => `<span class="pm-badge mono" dir="ltr" style="margin:2px">${esc(m)}</span>`).join('')}</td>
        <td>${esc(t('combo.strategy.' + c.strategy))}</td>
        <td>${c.enabled ? `<span class="badge ok">${esc(t('common.enabled'))}</span>` : `<span class="badge idle">${esc(t('common.disabled'))}</span>`}</td>
        <td class="td-actions">
          <button class="kr-btn" data-act="edit" data-id="${c.id}" title="${esc(t('actions.edit'))}">${icon('pencil',13)}</button>
          <button class="kr-btn danger" data-act="del" data-id="${c.id}" title="${esc(t('actions.delete'))}">${icon('trash',13)}</button>
        </td>
      </tr>`).join('')}</tbody></table></div></div></div>`
      : emptyState('exchange', t('combo.empty'), t('combo.emptySub'), `<button class="btn primary" id="comboAdd2">${icon('plus',15)} ${esc(t('combo.new'))}</button>`)}
  </div>`;
  const open = (c) => openComboModal(c, () => renderCombos(main));
  const addBtn = main.querySelector('#comboAdd'); if (addBtn) addBtn.onclick = () => open(null);
  const addBtn2 = main.querySelector('#comboAdd2'); if (addBtn2) addBtn2.onclick = () => open(null);
  main.querySelectorAll('[data-act="edit"]').forEach(b => b.onclick = () => open(combos.find(c => c.id === b.dataset.id)));
  main.querySelectorAll('[data-act="del"]').forEach(b => b.onclick = async () => {
    const c = combos.find(x => x.id === b.dataset.id);
    if (await confirmDialog({ text: esc(t('combo.confirmDel', { name: c.name })), danger: true })) {
      try { await api('/combos/' + c.id, 'DELETE'); toastDone(t('toast.deleted')); renderCombos(main); } catch { toastErr(); }
    }
  });
}
function openComboModal(c, onDone) {
  const isNew = !c;
  const html = `
    <div class="modal-head">
      <span class="mh-ic">${icon('exchange',18)}</span>
      <div><div class="modal-title">${esc(isNew ? t('combo.new') : t('combo.edit'))}</div><div class="modal-sub">${esc(t('combo.sub'))}</div></div>
      <button class="icon-btn modal-x">${icon('x',14)}</button>
    </div>
    <div class="modal-body">
      <div class="form-row">
        <div class="form-group"><label class="field-label">${esc(t('combo.name'))}</label><input class="input" id="cmName" value="${esc(c ? c.name : '')}" placeholder="my-coding-stack" /></div>
        <div class="form-group"><label class="field-label">${esc(t('combo.strategy'))}</label>
          <select class="input" id="cmStrategy">
            <option value="fallback" ${!c || c.strategy === 'fallback' ? 'selected' : ''}>${esc(t('combo.strategy.fallback'))}</option>
            <option value="round-robin" ${c && c.strategy === 'round-robin' ? 'selected' : ''}>${esc(t('combo.strategy.round-robin'))}</option>
            <option value="fastest" ${c && c.strategy === 'fastest' ? 'selected' : ''}>${esc(t('combo.strategy.fastest'))}</option>
          </select>
        </div>
      </div>
      <div class="form-group">
        <label class="field-label">${esc(t('combo.models'))}</label>
        <textarea class="input mono" id="cmModels" dir="ltr" placeholder="claude-sonnet-4-5&#10;openai/gpt-4o&#10;cfapi/@cf/meta/llama-3.3-70b-instruct-fp8-fast">${esc(c ? (c.models || []).join('\n') : '')}</textarea>
        <div class="field-hint">${esc(t('combo.modelsHint'))}</div>
      </div>
      <label class="check-row"><input type="checkbox" id="cmEnabled" ${!c || c.enabled ? 'checked' : ''} /> ${esc(t('common.enabled'))}</label>
    </div>
    <div class="modal-acts">
      <button class="btn" id="cmCancel">${icon('x',14)} ${esc(t('actions.cancel'))}</button>
      <button class="btn primary" id="cmSave">${icon('check',14)} ${esc(t('actions.save'))}</button>
    </div>`;
  const bd = openModal(html, true);
  bd.querySelector('#cmCancel').onclick = closeModal;
  bd.querySelector('#cmSave').onclick = async () => {
    const payload = {
      name: bd.querySelector('#cmName').value.trim(),
      strategy: bd.querySelector('#cmStrategy').value,
      models: bd.querySelector('#cmModels').value,
      enabled: bd.querySelector('#cmEnabled').checked,
    };
    if (!payload.name) { toastErr(t('err.required')); return; }
    if (!payload.models.trim()) { toastErr(t('combo.err.models')); return; }
    try {
      if (isNew) await api('/combos', 'POST', payload);
      else await api('/combos/' + c.id, 'PUT', payload);
      closeModal(); toastDone(t('toast.saved')); onDone();
    } catch (e) { toastErr(e.data && e.data.error === 'models_required' ? t('combo.err.models') : undefined); }
  };
}

/* ==================== SYSTEM & AGENTS (Node self-host) ==================== */
async function renderAgents(main, refresh) {
  main.innerHTML = `<div class="view">${viewHead('server', 'nav.agents', 'agents.sub')}<div class="panel"><div class="panel-body">${esc(t('common.loading'))}</div></div></div>`;
  let data;
  try { data = await api('/agents' + (refresh ? '?refresh=1' : '')); } catch { toastErr(); return; }
  if (!data || !data.supported) {
    main.innerHTML = `<div class="view">${viewHead('server', 'nav.agents', 'agents.sub')}
      <div class="panel"><div class="panel-body"><div class="kr-note">${icon('info',12)} ${esc(t('agents.workerNote'))}</div></div></div></div>`;
    return;
  }
  const agents = data.agents || [];
  const local = data.local || { servers: [], diskModels: [] };
  const installed = agents.filter(a => a.installed).length;
  const running = (local.servers || []).filter(s => s.running);
  const diskModels = local.diskModels || [];
  const diskBySource = {};
  for (const m of diskModels) { (diskBySource[m.source] = diskBySource[m.source] || []).push(m); }
  const agentIcon = { claude: 'sparkle', codex: 'command', cline: 'layers', opencode: 'cube', dsh: 'deepseek', hermes: 'send', antigravity: 'globe' };
  const agentDesc = { claude: 'agents.desc.claude', codex: 'agents.desc.codex', cline: 'agents.desc.cline', opencode: 'agents.desc.opencode', dsh: 'agents.desc.dsh', hermes: 'agents.desc.hermes', antigravity: 'agents.desc.antigravity' };
  const planRows = (a) => {
    const p = a.plan || {};
    const rows = [];
    if (p.email) rows.push([t('agents.plan.email'), p.email]);
    if (p.model) rows.push([t('agents.plan.model'), p.model]);
    if (p.provider) rows.push([t('agents.plan.provider'), p.provider]);
    if (p.authMode) rows.push([t('agents.plan.authMode'), t('agents.auth.' + p.authMode) === 'agents.auth.' + p.authMode ? p.authMode : t('agents.auth.' + p.authMode)]);
    if (p.lastUsedProvider) rows.push([t('agents.plan.lastUsed'), p.lastUsedProvider]);
    if (p.keys && p.keys.length) rows.push([t('agents.plan.keys'), p.keys.join(', ')]);
    if (p.auth && p.auth.length) rows.push([t('agents.plan.auth'), p.auth.map(x => x.id + (x.type === 'oauth' ? ' (OAuth)' : '')).join(', ')]);
    if (p.customProviders && p.customProviders.length) rows.push([t('agents.plan.customProviders'), p.customProviders.join(', ')]);
    if (p.envKeys && p.envKeys.length) rows.push([t('agents.plan.envKeys'), p.envKeys.join(', ')]);
    if (p.freeModels) rows.push([t('agents.plan.freeModels'), String(p.freeModels)]);
    if (p.extension) rows.push([t('agents.plan.extension'), t('common.enabled')]);
    if (p.account) rows.push([t('agents.plan.account'), t('agents.plan.loggedIn')]);
    if (p.expiresAt) rows.push([t('agents.plan.expires'), fmtDateTime(new Date(p.expiresAt).toISOString())]);
    return rows;
  };
  const cardStyle = 'border:1px solid var(--border);background:var(--card);padding:12px 14px;margin-bottom:10px';
  main.innerHTML = `
  <div class="view">
    ${viewHead('server', 'nav.agents', 'agents.sub', `
      <div class="top-actions">
        <button class="btn" id="agentsRefresh">${icon('refresh',14)} ${esc(t('agents.refresh'))}</button>
      </div>`)}

    <div class="panel" style="margin-bottom:14px">
      <div class="panel-head">${icon('server',16)} ${esc(t('agents.section.agents'))}
        <span class="badge acc" style="margin-inline-start:8px">${installed} / ${agents.length}</span>
      </div>
      <div class="panel-body">
        <div class="kr-note" style="margin-bottom:10px">${icon('info',12)} ${esc(t('agents.importedNote'))}</div>
        ${agents.map(a => `
          <div style="${cardStyle}">
            <div class="set-row" style="padding:0;align-items:flex-start">
              <div class="sr-info">
                <div class="sr-title">${icon(agentIcon[a.id] || 'server', 14)} ${esc(a.name)}
                  <span class="badge ${a.installed ? 'ok' : 'idle'}" style="margin-inline-start:6px">${a.installed ? esc(t('agents.installedBadge')) : esc(t('agents.notInstalled'))}</span>
                  ${a.plan && a.plan.label ? `<span class="badge acc" style="margin-inline-start:4px">${esc(a.plan.label)}</span>` : ''}
                </div>
                <div class="sr-sub">${esc(t(agentDesc[a.id] || 'agents.sub'))}</div>
              </div>
              <div class="chipbar">
                ${a.importable ? `<button class="btn sm primary" data-agent-import="${a.id}">${icon('download',13)} ${esc(t('agents.connect'))}</button>` : ''}
                ${a.id === 'opencode' ? `<button class="btn sm" data-agent-import="opencode-free">${icon('zap',13)} ${esc(t('agents.opencodeFree'))}</button>` : ''}
              </div>
            </div>
            ${!a.installed ? `<div class="kr-note" style="margin-top:8px">${icon('info',12)} ${esc(t('agents.notInstalledSub'))}</div>` : `
              <div style="margin-top:8px">
                ${a.binary && a.binary.path ? `<div class="kbd-row">${esc(t('agents.binary'))} <span class="mono" dir="ltr">${esc(a.binary.path)}</span></div>` : ''}
                ${(a.configPaths || []).length ? `<div class="kbd-row">${esc(t('agents.config'))} <span class="mono" dir="ltr">${esc(a.configPaths.slice(0, 3).join(' · '))}</span></div>` : ''}
                ${planRows(a).map(([k, v]) => `<div class="kbd-row">${esc(k)} <span class="mono" dir="ltr">${esc(v)}</span></div>`).join('')}
                ${(a.providers || []).length ? `<div style="margin-top:8px">${a.providers.map(p => `
                  <div class="set-row" style="padding:5px 0">
                    <div class="sr-info">
                      <div class="sr-title">${esc(p.name)}
                        ${p.free ? `<span class="badge ok" style="margin-inline-start:4px">${esc(t('agents.free'))}</span>` : ''}
                        ${p.hasKey ? `<span class="badge ok" style="margin-inline-start:4px">${esc(t('agents.keyOk'))}</span>` : `<span class="badge idle" style="margin-inline-start:4px">${esc(t('agents.noKey'))}</span>`}
                      </div>
                      <div class="sr-sub mono" dir="ltr">${esc(p.baseUrl)}${p.models && p.models.length ? ' · ' + esc(t('agents.models', { n: p.models.length })) : ''}</div>
                    </div>
                  </div>`).join('')}</div>` : `<div class="kr-note" style="margin-top:8px">${icon('info',12)} ${esc(t('agents.noProviders'))}</div>`}
                ${(a.notes || []).includes('oauth_only') ? `<div class="kr-note" style="margin-top:8px">${icon('lock',12)} ${esc(t('agents.oauthOnly'))}</div>` : ''}
                ${a.id === 'opencode' ? `<div class="kr-note" style="margin-top:8px">${icon('info',12)} ${esc(t('agents.freeNote'))}</div>` : ''}
              </div>`}
          </div>`).join('')}
      </div>
    </div>

    <div class="panel" style="margin-bottom:14px">
      <div class="panel-head">${icon('cube',16)} ${esc(t('agents.section.local'))}
        <span class="badge acc" style="margin-inline-start:8px">${running.length}</span>
      </div>
      <div class="panel-body">
        <div class="kr-note" style="margin-bottom:10px">${icon('info',12)} ${esc(t('agents.local.hint'))}</div>
        ${(local.servers || []).map(s => {
          const disk = diskBySource[s.id] || [];
          const canAdd = s.running || disk.length > 0;
          return `<div style="${cardStyle}">
            <div class="set-row" style="padding:0">
              <div class="sr-info">
                <div class="sr-title">${esc(s.name)}
                  <span class="badge ${s.running ? 'ok' : 'idle'}" style="margin-inline-start:6px">${s.running ? esc(t('agents.local.running')) : esc(t('agents.local.offline'))}</span>
                  ${s.running && s.models.length ? `<span class="pm-badge" style="margin-inline-start:6px">${icon('model',10)} ${esc(t('agents.models', { n: s.models.length }))}</span>` : ''}
                </div>
                <div class="sr-sub mono" dir="ltr">${esc(s.baseUrl)}</div>
                ${s.running && s.models.length ? `<div class="sr-sub mono" dir="ltr" style="margin-top:4px">${esc(s.models.slice(0, 8).map(m => m.id).join(' · '))}${s.models.length > 8 ? ' …' : ''}</div>` : ''}
              </div>
              <div class="chipbar">
                ${canAdd ? `<button class="btn sm ${s.running ? 'primary' : ''}" data-local-add="${s.id}">${icon('plus',13)} ${esc(s.running ? t('agents.local.add') : t('agents.local.addDisk'))}</button>` : ''}
              </div>
            </div>
          </div>`;
        }).join('')}
      </div>
    </div>

    <div class="panel" style="margin-bottom:14px">
      <div class="panel-head">${icon('model',16)} ${esc(t('agents.section.disk'))}
        <span class="badge acc" style="margin-inline-start:8px">${diskModels.length}</span>
      </div>
      <div class="panel-body">
        ${diskModels.length ? Object.entries(diskBySource).map(([src, list]) => `
          <div style="margin-bottom:10px">
            <div class="sr-title" style="margin-bottom:6px">${esc(t('agents.source.' + src))} <span class="pm-badge">${list.length}</span></div>
            <div style="display:flex;flex-wrap:wrap;gap:6px">${list.slice(0, 40).map(m => `<span class="badge idle mono" dir="ltr">${esc(m.name)}</span>`).join('')}${list.length > 40 ? `<span class="badge idle">+${list.length - 40}</span>` : ''}</div>
          </div>`).join('') : `<div class="kr-note">${icon('info',12)} ${esc(t('agents.local.diskEmpty'))}</div>`}
      </div>
    </div>
  </div>`;

  main.querySelector('#agentsRefresh').onclick = () => renderAgents(main, true);
  main.querySelectorAll('[data-agent-import]').forEach(btn => btn.onclick = async () => {
    const id = btn.dataset.agentImport;
    btn.disabled = true;
    const old = btn.innerHTML;
    btn.innerHTML = icon('refresh', 13) + ' ' + esc(t('agents.connecting'));
    try {
      const r = await api('/agents/import', 'POST', { agent: id });
      const parts = [];
      if (r.added && r.added.length) parts.push(t('agents.connected', { list: r.added.join('، ') }));
      if (r.updated && r.updated.length) parts.push(t('agents.updated', { list: r.updated.join('، ') }));
      if (parts.length) toastDone(parts.join(' · '));
      else toast(t('agents.nothing', { reason: (r.skipped || []).join('، ') || '—' }), { type: 'info', icon: 'info' });
      if (r.providers) STATE.providers = r.providers;
      renderChrome();
      await renderAgents(main);
    } catch (e) {
      toastErr(e && e.data && e.data.error ? e.data.error : undefined);
      btn.disabled = false; btn.innerHTML = old;
    }
  });
  main.querySelectorAll('[data-local-add]').forEach(btn => btn.onclick = async () => {
    const id = btn.dataset.localAdd;
    btn.disabled = true;
    try {
      const r = await api('/local/add', 'POST', { serverId: id });
      if (r.added && r.added.length) toastDone(t('agents.connected', { list: r.added.join('، ') }));
      else if (r.updated && r.updated.length) toastDone(t('agents.updated', { list: r.updated.join('، ') }));
      else toast(t('agents.already'), { type: 'info', icon: 'info' });
      if (r.providers) STATE.providers = r.providers;
      renderChrome();
      await renderAgents(main);
    } catch { toastErr(); btn.disabled = false; }
  });
}

/* ==================== LOGS ==================== */
async function renderLogs(main) {
  const f = STATE.logsFilters;
  main.innerHTML = `<div class="view">${viewHead('list', 'nav.logs', 'logs.sub')}${esc(t('common.loading'))}</div>`;
  await Promise.all([loadProviders(), loadKeys()]).catch(() => {});
  const models = [...new Set(STATE.providers.flatMap(p => p.models || []))].sort();
  main.innerHTML = `
  <div class="view">
    ${viewHead('list', 'nav.logs', 'logs.sub', `
      <div class="top-actions">
        <button class="btn" id="logCleanup">${icon('off',14)} ${esc(t('logs.cleanup'))}</button>
        <button class="btn" id="logCsv">${icon('download',14)} ${esc(t('logs.exportCsv'))}</button>
        <button class="btn danger" id="logClear">${icon('trash',14)} ${esc(t('logs.clearAll'))}</button>
      </div>`)}
    <div class="keys-toolbar">
      <select class="input" id="lfKey" style="width:auto"><option value="">${esc(t('logs.allKeys'))}</option>${STATE.keys.map(k => `<option value="${k.id}" ${f.key === k.id ? 'selected' : ''}>${esc(k.name)}</option>`).join('')}</select>
      <select class="input" id="lfProvider" style="width:auto"><option value="">${esc(t('logs.allProviders'))}</option>${STATE.providers.map(p => `<option value="${p.id}" ${f.provider === p.id ? 'selected' : ''}>${esc(p.name)}</option>`).join('')}</select>
      <select class="input" id="lfModel" style="width:auto;max-width:180px"><option value="">${esc(t('logs.allModels'))}</option>${models.map(m => `<option value="${esc(m)}" ${f.model === m ? 'selected' : ''}>${esc(m)}</option>`).join('')}</select>
      <select class="input" id="lfStatus" style="width:auto">
        <option value="">${esc(t('common.all'))}</option>
        <option value="ok" ${f.status === 'ok' ? 'selected' : ''}>${esc(t('logs.okOnly'))}</option>
        <option value="error" ${f.status === 'error' ? 'selected' : ''}>${esc(t('logs.errOnly'))}</option>
      </select>
      <input class="input" type="date" id="lfFrom" value="${esc(f.from || '')}" style="width:auto" dir="ltr" title="${esc(t('logs.from'))}" />
      <input class="input" type="date" id="lfTo" value="${esc(f.to || '')}" style="width:auto" dir="ltr" title="${esc(t('logs.to'))}" />
      <input class="input" id="lfQ" placeholder="${esc(t('common.search'))}" value="${esc(f.q || '')}" style="width:150px" />
      <button class="btn sm" id="lfClear">${icon('x',13)} ${esc(t('logs.clear'))}</button>
    </div>
    <div class="panel"><div class="panel-body" style="padding:0" id="logTableWrap">${esc(t('common.loading'))}</div>
      <div class="pager" id="logPager"></div>
    </div>
  </div>`;
  const collect = () => {
    f.key = $('#lfKey').value; f.provider = $('#lfProvider').value; f.model = $('#lfModel').value;
    f.status = $('#lfStatus').value; f.from = $('#lfFrom').value; f.to = $('#lfTo').value; f.q = $('#lfQ').value.trim();
    f.page = 1;
  };
  const loadLogs = async () => {
    const wrap = main.querySelector('#logTableWrap');
    wrap.innerHTML = `<div style="padding:20px;text-align:center;color:var(--text3)">${esc(t('common.loading'))}</div>`;
    const params = new URLSearchParams();
    for (const k of ['key','provider','model','status','from','to','q']) if (f[k]) params.set(k, f[k]);
    params.set('page', f.page); params.set('perPage', f.perPage);
    let j;
    try { j = await api('/logs?' + params.toString()); } catch { return; }
    STATE.logs = j;
    const rows = j.logs || [];
    if (!rows.length) { wrap.innerHTML = `<div style="padding:26px;text-align:center;color:var(--text3)">${esc(t('logs.empty'))}</div>`; }
    else {
      wrap.innerHTML = `<div class="table-wrap"><table class="tbl">
        <thead><tr><th>${esc(t('common.time'))}</th><th>${esc(t('common.key'))}</th><th>${esc(t('common.provider'))}</th><th>${esc(t('common.model'))}</th><th>${esc(t('logs.in'))}</th><th>${esc(t('logs.out'))}</th><th>${esc(t('logs.saved'))}</th><th>${esc(t('common.cost'))}</th><th>${esc(t('logs.latency'))}</th><th>${esc(t('common.status'))}</th><th></th></tr></thead>
        <tbody>${rows.map(r => `<tr>
          <td class="td-mono">${esc(fmtDateTime(r.ts))}</td>
          <td class="td-strong">${esc(r.key_name || '—')}</td>
          <td>${esc(r.provider_name || '—')}${r.upstream_key ? `<div class="td-mono" style="font-size:.62rem;color:var(--text3)" dir="ltr">${esc(r.upstream_key)}</div>` : ''}</td>
          <td class="td-mono">${esc(r.model)}${r.stream ? ' <span class="badge idle" style="font-size:.56rem">SSE</span>' : ''}${smartBadge(r.smart_route)}</td>
          <td class="num">${fmtNum(r.input_tokens)}</td>
          <td class="num">${fmtNum(r.output_tokens)}</td>
          <td class="num">${r.saved_tokens ? fmtNum(r.saved_tokens) : '—'}</td>
          <td class="num">$${fmtCost(r.cost)}</td>
          <td class="num">${fmtNum(r.latency_ms)}ms</td>
          <td>${r.ok ? `<span class="badge ok">${r.status_code}</span>` : `<span class="badge bad">${r.status_code}</span>`}</td>
          <td class="td-actions">${r.error ? `<button class="kr-btn" title="${esc(r.error.slice(0,200))}">${icon('alert',13)}</button>` : ''}</td>
        </tr>`).join('')}</tbody></table></div>`;
    }
    const pages = Math.ceil(j.total / f.perPage);
    main.querySelector('#logPager').innerHTML = `
      <span class="pg-info">${esc(t('logs.totalFound', { n: fmtNum(j.total) }))}</span>
      <button class="btn sm" id="pgPrev" ${f.page <= 1 ? 'disabled' : ''}>${icon('chevron',13)} ${esc(t('common.prev'))}</button>
      <span class="pg-info">${f.page} / ${pages || 1}</span>
      <button class="btn sm" id="pgNext" ${f.page >= pages ? 'disabled' : ''}>${esc(t('common.next'))} ${icon('chevron',13)}</button>`;
    const prev = main.querySelector('#pgPrev'), next = main.querySelector('#pgNext');
    if (prev) prev.onclick = () => { f.page--; loadLogs(); };
    if (next) next.onclick = () => { f.page++; loadLogs(); };
  };
  ['#lfKey','#lfProvider','#lfModel','#lfStatus','#lfFrom','#lfTo'].forEach(s => { $(s).onchange = () => { collect(); loadLogs(); }; });
  $('#lfQ').onkeydown = e => { if (e.key === 'Enter') { collect(); loadLogs(); } };
  $('#lfClear').onclick = () => { for (const k of ['key','provider','model','status','from','to','q']) delete f[k]; renderLogs(main); };
  main.querySelector('#logCleanup').onclick = async () => { try { await api('/logs/cleanup', 'POST', {}); toastDone(t('set.reset.done')); loadLogs(); } catch { toastErr(); } };
  main.querySelector('#logClear').onclick = async () => {
    if (await confirmDialog({ text: esc(t('logs.confirmClear')), danger: true })) {
      try { await api('/logs', 'DELETE'); toastDone(t('set.reset.done')); loadLogs(); } catch { toastErr(); }
    }
  };
  main.querySelector('#logCsv').onclick = async () => {
    const params = new URLSearchParams();
    for (const k of ['key','provider','model','status','from','to','q']) if (f[k]) params.set(k, f[k]);
    params.set('page', 1); params.set('perPage', 200);
    try {
      const j = await api('/logs?' + params.toString());
      const rows = j.logs || [];
      const head = 'time,key,provider,upstream_key,model,input,output,saved_tokens,cost_usd,latency_ms,status,stream,smart_route,error';
      const csv = [head, ...rows.map(r => [
        r.ts, r.key_name, r.provider_name, '"' + String(r.upstream_key || '').replace(/"/g, '""') + '"', r.model, r.input_tokens, r.output_tokens, r.saved_tokens || 0, r.cost, r.latency_ms, r.status_code, r.stream ? 'yes' : 'no', '"' + String(r.smart_route || '').replace(/"/g, '""') + '"', '"' + String(r.error || '').replace(/"/g, '""').slice(0, 200) + '"',
      ].join(','))].join('\n');
      downloadFile('api-router-logs.csv', csv, 'text/csv');
    } catch { toastErr(); }
  };
  loadLogs();
}
function downloadFile(name, content, type) {
  const blob = new Blob([content], { type: type || 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = name;
  document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 400);
}
async function exportBackup() {
  try {
    const j = await api('/export');
    downloadFile('api-panel-backup-' + new Date().toISOString().slice(0, 10) + '.json', JSON.stringify(j, null, 2));
    toastDone(t('set.export'));
  } catch { toastErr(); }
}

/* ==================== USAGE ==================== */
async function renderUsage(main) {
  main.innerHTML = `<div class="view">${viewHead('chart', 'nav.usage', 'usage.sub')}${esc(t('common.loading'))}</div>`;
  let j;
  try { j = await api('/stats?days=' + RT.range); } catch { return; }
  STATE.stats = j;
  const groups = {
    key: { title: t('usage.byKey'), rows: (j.byKey || []) },
    model: { title: t('usage.byModel'), rows: (j.byModel || []) },
    provider: { title: t('usage.byProvider'), rows: (j.byProvider || []) },
  };
  const g = groups[RT.usageGroup] || groups.key;
  const maxReq = Math.max(1, ...g.rows.map(r => r.requests));
  main.innerHTML = `
  <div class="view">
    ${viewHead('chart', 'nav.usage', 'usage.sub', `
      <div class="dash-range">
        ${[7,14,30].map(d => `<button class="${RT.range === d ? 'on' : ''}" data-range="${d}">${t('dash.days' + d)}</button>`).join('')}
      </div>`)}
    <div class="keys-toolbar">
      <div class="seg" id="usageSeg">
        <button data-g="key" class="${RT.usageGroup === 'key' ? 'on' : ''}">${esc(t('usage.byKey'))}</button>
        <button data-g="model" class="${RT.usageGroup === 'model' ? 'on' : ''}">${esc(t('usage.byModel'))}</button>
        <button data-g="provider" class="${RT.usageGroup === 'provider' ? 'on' : ''}">${esc(t('usage.byProvider'))}</button>
      </div>
    </div>
    <div class="stat-grid">
      <div class="stat-card"><div class="sc-ic">${icon('zap',16)}</div><div class="sc-val">${fmtNum(j.totals.requests)}</div><div class="sc-label">${esc(t('usage.requestCount'))}</div></div>
      <div class="stat-card"><div class="sc-ic">${icon('model',16)}</div><div class="sc-val">${fmtNum(j.totals.tokens)}</div><div class="sc-label">${esc(t('usage.tokenCount'))}</div></div>
      <div class="stat-card"><div class="sc-ic">${icon('wallet',16)}</div><div class="sc-val">$${fmtCost(j.totals.cost)}</div><div class="sc-label">${esc(t('usage.costCount'))}</div></div>
      <div class="stat-card"><div class="sc-ic">${icon('alert',16)}</div><div class="sc-val">${fmtNum(j.totals.errors)}</div><div class="sc-label">${esc(t('dash.errors'))}</div></div>
    </div>
    <div class="panel">
      <div class="panel-head">${icon('chart',16)} ${esc(g.title)}</div>
      <div class="panel-body" style="padding:0">
        ${g.rows.length ? `<div class="table-wrap"><table class="tbl">
          <thead><tr><th>${esc(t('common.key'))}</th><th style="width:34%">${esc(t('usage.requestCount'))}</th><th>${esc(t('usage.tokenCount'))}</th><th>${esc(t('usage.costCount'))}</th></tr></thead>
          <tbody>${g.rows.map(r => `<tr>
            <td class="td-strong">${esc(r.name)}</td>
            <td><div style="display:flex;align-items:center;gap:8px"><div class="usage-bar ok" style="flex:1;min-width:60px"><i style="width:${Math.max(3, Math.round(r.requests / maxReq * 100))}%"></i></div><span class="num" style="font-size:.72rem">${fmtNum(r.requests)}</span></div></td>
            <td class="num">${fmtNum(r.tokens)}</td>
            <td class="num">$${fmtCost(r.cost)}</td>
          </tr>`).join('')}</tbody>
        </table></div>` : `<div style="padding:26px;text-align:center;color:var(--text3)">${esc(t('usage.noData'))}</div>`}
      </div>
    </div>
  </div>`;
  main.querySelectorAll('[data-range]').forEach(b => b.onclick = () => { RT.range = +b.dataset.range; renderUsage(main); });
  main.querySelectorAll('#usageSeg button').forEach(b => b.onclick = () => { RT.usageGroup = b.dataset.g; renderUsage(main); });
}

/* ==================== DOCS ==================== */
function renderDocs(main) {
  const origin = location.origin;
  const key = STATE.keys.find(k => k.enabled) || STATE.keys[0];
  const keyVal = key ? key.key : 'sk-gp-YOUR-KEY';
  const model = STATE.models && STATE.models[0] ? STATE.models[0].name : 'MODEL_NAME';
  const endpoints = [
    ['POST', '/v1/chat/completions', 'OpenAI Chat (stream + tools)'],
    ['POST', '/v1/messages', 'Anthropic Messages'],
    ['POST', '/v1beta/models/{model}:generateContent', 'Gemini native'],
    ['POST', '/v1beta/models/{model}:streamGenerateContent', 'Gemini streaming'],
    ['GET', '/v1/models', 'Model list'],
    ['POST', '/v1/embeddings', 'Embeddings'],
    ['POST', '/v1/responses', 'OpenAI Responses API'],
    ['POST', '/v1/images/generations', 'Image generation'],
    ['POST', '/v1/audio/speech', 'Text to speech'],
    ['POST', '/v1/audio/transcriptions', 'Speech to text'],
    ['*', '/openai/* · /anthropic/* · /gemini/*', 'Prefix aliases'],
  ];
  const code = (id, txt) => `
    <div class="code-block"><pre id="${id}">${esc(txt)}</pre>
      <button class="cb-copy" data-code="${id}">${icon('copy',13)}</button>
    </div>`;
  main.innerHTML = `
  <div class="view">
    ${viewHead('book', 'nav.docs', 'docs.sub')}
    <div class="panel" style="margin-bottom:14px">
      <div class="panel-head">${icon('globe',16)} ${esc(t('docs.baseUrl'))}</div>
      <div class="panel-body">
        <div class="kc-secret" style="max-width:520px">
          <span class="ks-val revealed" style="font-weight:700">${esc(origin)}</span>
          <button class="ks-btn" id="docsCopyBase">${icon('copy',13)}</button>
        </div>
        ${STATE.keys.length ? `
        <div style="margin-top:12px;display:flex;align-items:center;gap:10px;flex-wrap:wrap">
          <span style="font-size:.78rem;color:var(--text3)">${esc(t('docs.selectKey'))}</span>
          <select class="input" id="docsKey" style="width:auto;min-width:180px">${STATE.keys.map(k => `<option value="${esc(k.key)}" ${k.id === (key && key.id) ? 'selected' : ''}>${esc(k.name)}</option>`).join('')}</select>
        </div>` : `<div class="field-hint" style="margin-top:10px">${esc(t('docs.noKeys'))}</div>`}
        <div class="field-hint" style="margin-top:12px">${esc(t('docs.clients'))}</div>
      </div>
    </div>
    <div class="panel" style="margin-bottom:14px">
      <div class="panel-head">${icon('command',16)} ${esc(t('docs.endpoints'))}</div>
      <div class="panel-body docs-list" style="padding:12px 18px">
        ${endpoints.map(e => `<div class="docs-item">
          <span class="di-method">${e[0]}</span><span class="di-path">${esc(e[1])}</span>
          <span class="di-desc">${esc(e[2])}</span>
        </div>`).join('')}
      </div>
    </div>
    <div class="panel">
      <div class="panel-head">${icon('terminal',16)} ${esc(t('docs.examples'))}</div>
      <div class="panel-body" style="padding-bottom:18px">
        ${code('exCurl', `curl ${origin}/v1/chat/completions \\\n  -H "Authorization: Bearer ${keyVal}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"model":"${model}","messages":[{"role":"user","content":"Hello API Router!"}]}'`)}
        ${code('exJs', `// JavaScript / OpenAI SDK\nimport OpenAI from "openai";\n\nconst client = new OpenAI({\n  apiKey: "${keyVal}",\n  baseURL: "${origin}/v1",\n});\n\nconst res = await client.chat.completions.create({\n  model: "${model}",\n  messages: [{ role: "user", content: "Hello!" }],\n});\nconsole.log(res.choices[0].message.content);`)}
        ${code('exPy', `# Python / openai SDK\nfrom openai import OpenAI\n\nclient = OpenAI(\n    api_key="${keyVal}",\n    base_url="${origin}/v1",\n)\n\nresp = client.chat.completions.create(\n    model="${model}",\n    messages=[{"role": "user", "content": "Hello!"}],\n)\nprint(resp.choices[0].message.content)`)}
        ${code('exAnthropic', `# Anthropic SDK\nfrom anthropic import Anthropic\n\nclient = Anthropic(\n    api_key="${keyVal}",\n    base_url="${origin}",\n)\n\nmsg = client.messages.create(\n    model="${model}",\n    max_tokens=512,\n    messages=[{"role": "user", "content": "Hello!"}],\n)\nprint(msg.content[0].text)`)}
      </div>
    </div>
  </div>`;
  main.querySelector('#docsCopyBase').onclick = async () => { if (await copyText(origin)) toastDone(t('actions.copied')); };
  const sel = main.querySelector('#docsKey');
  if (sel) sel.onchange = () => renderDocs(main);
  main.querySelectorAll('.cb-copy').forEach(b => b.onclick = async () => {
    const txt = document.getElementById(b.dataset.code).textContent;
    if (await copyText(txt)) { b.classList.add('copied'); toastDone(t('actions.copied')); setTimeout(() => b.classList.remove('copied'), 900); }
  });
}

/* ==================== CLOUDFLARE (binding + multi-account + tunnel) ==================== */
async function renderWorkersAI(main) {
  main.innerHTML = `<div class="view">${viewHead('sparkle', 'nav.workersai', 'wa.sub')}<div class="panel"><div class="panel-body">${esc(t('common.loading'))}</div></div></div>`;
  let j, cf, tn, sys;
  try {
    [j, cf, tn, sys] = await Promise.all([
      api('/workers-ai').catch(() => ({})),
      api('/cf-accounts').catch(() => ({ ok: false, providers: [] })),
      api('/tunnel').catch(() => ({ ok: false, available: false })),
      api('/system').catch(() => ({})),
    ]);
  } catch { return; }
  const binding = !!j.binding;
  const prov = j.provider;
  const models = j.models || [];
  const cfProvs = cf.providers || [];
  const tunnelAvailable = !!tn.available;
  const tunnelRunning = !!tn.running;

  main.innerHTML = `
  <div class="view">
    ${viewHead('sparkle', 'nav.workersai', 'wa.sub')}

    <div class="panel" style="margin-bottom:14px">
      <div class="panel-head">${icon('sparkle',16)} ${esc(t('wa.status'))}</div>
      <div class="panel-body">
        <div class="set-row">
          <div class="sr-info">
            <div class="sr-title">${esc(t('wa.binding'))}</div>
            <div class="sr-sub">${binding ? esc(t('wa.bindingOn')) : esc(t('wa.bindingOff'))}</div>
          </div>
          ${binding
            ? `<span class="badge ok">${icon('check',11)} ${esc(t('wa.bound'))}</span>`
            : `<span class="badge bad">${icon('alert',11)} ${esc(t('wa.notBound'))}</span>`}
        </div>
        ${binding ? `
        <div class="set-row">
          <div class="sr-info">
            <div class="sr-title">${esc(t('wa.channel'))}</div>
            <div class="sr-sub">${prov ? esc(prov.name) + ' — ' + (prov.models || []).length + ' ' + esc(t('common.model')) : esc(t('wa.noChannel'))}</div>
          </div>
          <div class="chipbar">
            ${prov && prov.enabled
              ? `<button class="btn" id="waDisable">${icon('off',13)} ${esc(t('actions.disable'))}</button>`
              : `<button class="btn primary" id="waEnable">${icon('plus',13)} ${esc(t('wa.enable'))}</button>`}
            ${prov ? `<button class="btn" id="waTest">${icon('zap',13)} ${esc(t('prov.test'))}</button>` : ''}
            <button class="btn" id="waRefreshModels">${icon('refresh',13)} ${esc(t('wa.refreshModels'))}</button>
          </div>
        </div>` : ''}
        ${!binding ? `<div class="kr-note">${icon('info',12)} ${esc(t('wa.howTo'))}</div>` : ''}
      </div>
    </div>

    <div class="panel" style="margin-bottom:14px">
      <div class="panel-head">${icon('layers',16)} ${esc(t('cf.accounts'))}
        <span class="badge acc" style="margin-inline-start:8px">${cfProvs.reduce((a, p) => a + (p.accounts || []).length, 0)}</span>
        <div class="chipbar" style="margin-inline-start:auto">
          ${cfProvs.length ? `<button class="btn sm" id="cfFetchModels">${icon('refresh',13)} ${esc(t('prov.fetch'))}</button>` : ''}
          <button class="btn sm primary" id="cfAdd">${icon('plus',13)} ${esc(t('cf.add'))}</button>
        </div>
      </div>
      <div class="panel-body">
        <div class="kr-note" style="margin-bottom:10px">${icon('info',12)} ${esc(t('cf.hint'))}</div>
        ${cfProvs.length ? cfProvs.map(p => `
          <div style="margin-bottom:14px">
            <div class="prov-line" style="margin-bottom:6px">
              <span class="status-dot ${statusDotCls(p.status)}"></span>
              <span class="provider-name">${esc(p.name)}</span>
              <span class="pm-badge">${icon('model',10)} ${(p.models || []).length} ${esc(t('common.model'))}</span>
              ${p.latencyMs ? `<span class="pm-badge">${icon('zap',10)} ${p.latencyMs}ms</span>` : ''}
              ${p.enabled ? '' : `<span class="badge idle">${esc(t('common.disabled'))}</span>`}
            </div>
            <div class="table-wrap"><table class="tbl">
              <thead><tr><th>${esc(t('cf.label'))}</th><th>Account ID</th><th>${esc(t('cf.token'))}</th><th>${esc(t('common.status'))}</th><th>${esc(t('cf.usage'))}</th><th></th></tr></thead>
              <tbody>${(p.accounts || []).map(a => `<tr>
                <td class="td-strong">${esc(a.label || '—')}</td>
                <td class="td-mono" dir="ltr">${esc(a.accountId || '—')}</td>
                <td class="td-mono" dir="ltr">${esc(a.tokenMasked || '—')}</td>
                <td><span class="status-dot ${statusDotCls(a.status)}"></span> ${esc(t('st.' + (a.status === 'valid' ? 'valid' : a.status === 'invalid' ? 'invalid' : a.status === 'warn' ? 'warn' : 'unknown')))}${a.lastLatency ? ` · ${a.lastLatency}ms` : ''}</td>
                <td class="td-mono">${fmtNum(a.usedRequests || 0)} ${esc(t('unit.req'))} · ${fmtNum(a.usedTokens || 0)} ${esc(t('unit.tok'))}</td>
                <td class="td-actions">
                  <button class="kr-btn" data-cf-act="test" data-p="${p.id}" data-k="${a.keyId}" title="${esc(t('prov.test'))}">${icon('zap',13)}</button>
                  <button class="kr-btn" data-cf-act="toggle" data-p="${p.id}" data-k="${a.keyId}" data-en="${a.enabled ? '0' : '1'}" title="${esc(a.enabled ? t('actions.disable') : t('actions.enable'))}">${icon(a.enabled ? 'off' : 'check',13)}</button>
                  <button class="kr-btn danger" data-cf-act="remove" data-p="${p.id}" data-k="${a.keyId}" title="${esc(t('actions.delete'))}">${icon('trash',13)}</button>
                </td>
              </tr>`).join('')}</tbody>
            </table></div>
          </div>`).join('') : `<div style="padding:10px;color:var(--text3);font-size:.8rem">${esc(t('cf.empty'))}</div>`}
      </div>
    </div>

    <div class="panel" style="margin-bottom:14px">
      <div class="panel-head">${icon('globe',16)} ${esc(t('tunnel.title'))}
        ${tunnelAvailable ? `<span class="badge ${tunnelRunning ? 'ok' : 'idle'}" style="margin-inline-start:8px">${tunnelRunning ? esc(t('tunnel.running')) : esc(t('tunnel.stopped'))}</span>` : ''}
      </div>
      <div class="panel-body">
        ${!tunnelAvailable ? `<div class="kr-note">${icon('info',12)} ${esc(t('tunnel.workerNote'))}</div>` : `
        <div class="set-row">
          <div class="sr-info">
            <div class="sr-title">${esc(t('tunnel.publicUrl'))}</div>
            <div class="sr-sub" dir="ltr">${tn.url ? `<span class="mono">${esc(tn.url)}</span>` : esc(t('tunnel.noUrl'))}</div>
          </div>
          <div class="chipbar">
            ${tn.url ? `<button class="btn sm" id="tnCopy">${icon('copy',13)} ${esc(t('actions.copy'))}</button>` : ''}
            ${tunnelRunning
              ? `<button class="btn sm" id="tnStop">${icon('off',13)} ${esc(t('tunnel.stop'))}</button><button class="btn sm" id="tnRestart">${icon('refresh',13)} ${esc(t('tunnel.restart'))}</button>`
              : `<button class="btn sm primary" id="tnStart">${icon('zap',13)} ${esc(t('tunnel.start'))}</button>`}
            ${tn.binary && !tn.binary.found ? `<button class="btn sm" id="tnInstall">${icon('download',13)} ${esc(t('tunnel.install'))}</button>` : ''}
          </div>
        </div>
        <div class="set-row">
          <div class="sr-info"><div class="sr-title">${esc(t('tunnel.localUrl'))}</div><div class="sr-sub mono" dir="ltr">${esc(tn.localUrl || '')}</div></div>
          <div class="sr-info"><div class="sr-title">${esc(t('tunnel.binary'))}</div><div class="sr-sub mono" dir="ltr">${tn.binary && tn.binary.found ? esc(tn.binary.path) + ' (' + esc(tn.binary.source) + ')' : esc(t('tunnel.binaryMissing'))}</div></div>
        </div>
        ${tn.lastError ? `<div class="kr-note" style="color:var(--bad)">${icon('alert',12)} ${esc(tn.lastError)}</div>` : ''}
        <div class="form-row3" style="margin-top:8px">
          <div class="form-group"><label class="field-label">${esc(t('tunnel.mode'))}</label>
            <select class="input" id="tnMode">
              <option value="quick" ${(tn.config && tn.config.mode) !== 'token' ? 'selected' : ''}>${esc(t('tunnel.mode.quick'))}</option>
              <option value="token" ${(tn.config && tn.config.mode) === 'token' ? 'selected' : ''}>${esc(t('tunnel.mode.token'))}</option>
            </select>
          </div>
          <div class="form-group"><label class="field-label">${esc(t('tunnel.token'))}</label><input class="input mono" id="tnToken" dir="ltr" type="password" placeholder="${tn.config && tn.config.tokenSet ? '••••••••' : 'eyJhIjoi…'}" /></div>
          <div class="form-group"><label class="field-label">${esc(t('tunnel.customUrl'))}</label><input class="input mono" id="tnUrl" dir="ltr" placeholder="https://ai.example.com" value="${esc((tn.config && tn.config.url) || '')}" /></div>
        </div>
        <div class="form-row">
          <div class="form-group"><label class="field-label">${esc(t('tunnel.customArgs'))}</label><input class="input mono" id="tnArgs" dir="ltr" placeholder="--protocol quic" value="${esc((tn.config && tn.config.customArgs) || '')}" /><div class="field-hint">${esc(t('tunnel.argsHint'))}</div></div>
          <div class="form-group" style="display:flex;align-items:flex-end;gap:10px;padding-bottom:8px">
            <label class="check-row"><input type="checkbox" id="tnAuto" ${!tn.config || tn.config.autoDownload !== false ? 'checked' : ''} /> ${esc(t('tunnel.autoDownload'))}</label>
            <button class="btn" id="tnSave">${icon('save',14)} ${esc(t('actions.save'))}</button>
          </div>
        </div>
        ${(tn.logTail && tn.logTail.length) ? `<pre class="mono" dir="ltr" style="max-height:120px;overflow:auto;font-size:.66rem;background:var(--paper-2);border:1px solid var(--ink);padding:8px;margin-top:8px">${esc(tn.logTail.join('\n'))}</pre>` : ''}
        `}
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">${icon('model',16)} ${esc(t('wa.models'))} <span class="badge acc" style="margin-inline-start:8px">${models.length}</span></div>
      <div class="panel-body" style="padding:0">
        <div class="table-wrap"><table class="tbl">
          <thead><tr><th>${esc(t('models.name'))}</th><th>${esc(t('wa.kind'))}</th><th>${esc(t('common.status'))}</th></tr></thead>
          <tbody>${models.map(m => {
            const kind = /bge|embed/i.test(m) ? t('wa.kindEmbed') : /whisper/i.test(m) ? t('wa.kindSTT') : /flux|sdxl|imagen/i.test(m) ? t('wa.kindImage') : t('wa.kindChat');
            const on = (prov && (prov.models || []).includes(m)) || cfProvs.some(p => (p.models || []).includes(m));
            return `<tr><td class="td-mono td-strong">${esc(m)}</td><td>${esc(kind)}</td>
              <td>${on ? `<span class="badge ok">✓ ${esc(t('common.enabled'))}</span>` : `<span class="badge idle">${esc(t('common.disabled'))}</span>`}</td></tr>`;
          }).join('')}</tbody>
        </table></div>
      </div>
    </div>
  </div>`;

  const enable = main.querySelector('#waEnable');
  if (enable) enable.onclick = async () => {
    try { await api('/workers-ai', 'POST', { action: 'enable' }); toastDone(t('wa.enabled')); renderWorkersAI(main); await loadProviders(); renderChrome(); }
    catch { toastErr(); }
  };
  const disable = main.querySelector('#waDisable');
  if (disable) disable.onclick = async () => {
    try { await api('/workers-ai', 'POST', { action: 'disable' }); toast(t('wa.disabled'), { type: 'info' }); renderWorkersAI(main); await loadProviders(); renderChrome(); }
    catch { toastErr(); }
  };
  const test = main.querySelector('#waTest');
  if (test) test.onclick = async () => {
    test.classList.add('testing');
    try {
      const r = await api('/providers/' + prov.id + '/test', 'POST', { saveModels: false });
      if (r.result.status === 'valid') toastDone(t('prov.testOk', { ms: r.result.latency }));
      else toast(t('prov.testErr') + (r.result.error ? ' — ' + r.result.error : ''), { type: 'bad', icon: 'alert' });
    } catch { toastErr(); }
    finally { test.classList.remove('testing'); }
  };
  const refreshModels = main.querySelector('#waRefreshModels');
  if (refreshModels) refreshModels.onclick = async () => {
    try { await api('/workers-ai', 'POST', { action: 'refresh-models' }); toastDone(t('wa.modelsRefreshed')); renderWorkersAI(main); }
    catch { toastErr(); }
  };

  /* multi-account REST actions */
  const cfAdd = main.querySelector('#cfAdd');
  if (cfAdd) cfAdd.onclick = () => openCfAccountModal(cfProvs, () => renderWorkersAI(main));
  const cfFetch = main.querySelector('#cfFetchModels');
  if (cfFetch) cfFetch.onclick = async () => {
    cfFetch.classList.add('testing');
    try {
      let total = 0;
      for (const p of cfProvs) {
        const r = await api('/cf-accounts', 'POST', { action: 'fetch-models', providerId: p.id });
        total += r.count || 0;
      }
      toastDone(t('cf.modelsFetched', { n: total }));
      renderWorkersAI(main); await loadProviders();
    } catch (e) { toastErr(e.data && e.data.error === 'no_models' ? t('cf.noModels') : undefined); }
    finally { cfFetch.classList.remove('testing'); }
  };
  main.querySelectorAll('[data-cf-act]').forEach(b => b.onclick = async () => {
    const act = b.dataset.cfAct, providerId = b.dataset.p, keyId = b.dataset.k;
    try {
      if (act === 'test') {
        b.classList.add('testing');
        const r = await api('/cf-accounts', 'POST', { action: 'test', providerId, keyId });
        if (r.result.status === 'valid') toastDone(t('prov.testOk', { ms: r.result.latency }));
        else toast(t('prov.testErr') + (r.result.error ? ' — ' + r.result.error : ''), { type: 'bad', icon: 'alert' });
      } else if (act === 'toggle') {
        await api('/cf-accounts', 'POST', { action: 'toggle', providerId, keyId, enabled: b.dataset.en === '1' });
      } else if (act === 'remove') {
        if (!(await confirmDialog({ text: esc(t('cf.confirmRemove')), danger: true }))) return;
        await api('/cf-accounts', 'POST', { action: 'remove', providerId, keyId });
        toastDone(t('toast.deleted'));
      }
      renderWorkersAI(main); await loadProviders(); renderChrome();
    } catch { toastErr(); }
  });

  /* tunnel actions */
  const tnCopy = main.querySelector('#tnCopy');
  if (tnCopy) tnCopy.onclick = async () => { if (await copyText(tn.url)) toastDone(t('actions.copied')); };
  const tnConfig = () => ({
    mode: main.querySelector('#tnMode').value,
    token: main.querySelector('#tnToken').value.trim() || undefined,
    url: main.querySelector('#tnUrl').value.trim(),
    customArgs: main.querySelector('#tnArgs').value.trim(),
    autoDownload: main.querySelector('#tnAuto').checked,
  });
  const tnPost = async (action, extra) => {
    try {
      const r = await api('/tunnel', 'POST', { action, ...(extra || {}) });
      if (r.ok === false && r.error) toastErr(r.error);
      else if (r.lastError && action !== 'stop') toast(r.lastError, { type: 'bad', icon: 'alert' });
      renderWorkersAI(main);
      return r;
    } catch (e) { toastErr(e.data && e.data.error); return null; }
  };
  const tnStart = main.querySelector('#tnStart');
  if (tnStart) tnStart.onclick = () => tnPost('start', { config: tnConfig() });
  const tnStop = main.querySelector('#tnStop');
  if (tnStop) tnStop.onclick = () => tnPost('stop');
  const tnRestart = main.querySelector('#tnRestart');
  if (tnRestart) tnRestart.onclick = () => tnPost('restart', { config: tnConfig() });
  const tnSave = main.querySelector('#tnSave');
  if (tnSave) tnSave.onclick = async () => {
    try { await api('/tunnel', 'POST', { action: 'config', config: tnConfig() }); toastDone(t('toast.saved')); renderWorkersAI(main); } catch { toastErr(); }
  };
  const tnInstall = main.querySelector('#tnInstall');
  if (tnInstall) tnInstall.onclick = async () => {
    tnInstall.classList.add('testing');
    const el = toast(t('tunnel.installing'), { type: 'info', icon: 'download', timeout: 0 });
    try { const r = await api('/tunnel', 'POST', { action: 'install' }); el.remove(); toastDone(t('tunnel.installed')); renderWorkersAI(main); }
    catch (e) { el.remove(); toastErr(e.data && e.data.error); }
  };
}

function openCfAccountModal(providers, onDone) {
  const html = `
    <div class="modal-head">
      <span class="mh-ic">${icon('sparkle',18)}</span>
      <div><div class="modal-title">${esc(t('cf.add'))}</div><div class="modal-sub">${esc(t('cf.addSub'))}</div></div>
      <button class="icon-btn modal-x">${icon('x',14)}</button>
    </div>
    <div class="modal-body">
      <div class="form-row">
        <div class="form-group"><label class="field-label">${esc(t('cf.label'))}</label><input class="input" id="cfLabel" placeholder="Account 1" /></div>
        <div class="form-group"><label class="field-label">${esc(t('cf.provider'))}</label>
          <select class="input" id="cfProvider">
            <option value="">${esc(t('cf.newProvider'))}</option>
            ${providers.map(p => `<option value="${p.id}">${esc(p.name)}</option>`).join('')}
          </select>
        </div>
      </div>
      <div class="form-group"><label class="field-label">Account ID</label><input class="input mono" id="cfAccountId" dir="ltr" placeholder="${esc(t('cf.accountIdPh'))}" /><div class="field-hint">${esc(t('cf.accountIdHint'))}</div></div>
      <div class="form-group"><label class="field-label">API Token</label><input class="input mono" id="cfToken" dir="ltr" type="password" placeholder="cf-…" /><div class="field-hint">${esc(t('cf.tokenHint'))}</div></div>
      <div class="form-group"><label class="field-label">${esc(t('prov.models'))}</label><textarea class="input mono" id="cfModels" dir="ltr" placeholder="@cf/meta/llama-3.3-70b-instruct-fp8-fast&#10;@cf/baai/bge-m3"></textarea><div class="field-hint">${esc(t('cf.modelsHint'))}</div></div>
    </div>
    <div class="modal-acts">
      <button class="btn" id="cfCancel">${icon('x',14)} ${esc(t('actions.cancel'))}</button>
      <button class="btn primary" id="cfSave">${icon('check',14)} ${esc(t('actions.save'))}</button>
    </div>`;
  const bd = openModal(html, true);
  bd.querySelector('#cfCancel').onclick = closeModal;
  bd.querySelector('#cfSave').onclick = async () => {
    const token = bd.querySelector('#cfToken').value.trim();
    if (!token) { toastErr(t('cf.err.token')); return; }
    const models = bd.querySelector('#cfModels').value.split(/[\n,]/).map(s => s.trim()).filter(Boolean);
    try {
      await api('/cf-accounts', 'POST', {
        action: 'add',
        providerId: bd.querySelector('#cfProvider').value || undefined,
        name: bd.querySelector('#cfLabel').value.trim() || undefined,
        label: bd.querySelector('#cfLabel').value.trim(),
        accountId: bd.querySelector('#cfAccountId').value.trim(),
        token, models,
      });
      closeModal(); toastDone(t('cf.added')); onDone();
    } catch (e) {
      const code = e.data && e.data.error;
      toastErr(code === 'account_id_required' ? t('prov.err.accountId') : code === 'duplicate_account' ? t('cf.err.duplicate') : undefined);
    }
  };
}

/* ==================== SETTINGS ==================== */
async function renderSettings(main) {
  if (!STATE.settings) { try { await loadSettings(); } catch { return; } }
  let sys = null;
  try { sys = await api('/system'); } catch { /* optional */ }
  const s = STATE.settings;
  const updStatusText = (sysInfo) => {
    const u = sysInfo && sysInfo.update;
    if (!u) return '';
    if (u.applying) return t('upd.applying');
    if (u.lastError) return t('upd.error', { e: u.lastError });
    if (u.available && u.latest) return t('upd.available', { v: u.latest.version || '?' });
    if (u.pendingRestart) return t('upd.pending');
    const cur = (u.current && u.current.version) || APP_VERSION;
    if (u.lastCheck) return t('upd.upToDate', { v: cur }) + ' · ' + t('upd.lastCheck', { t: fmtDateTime(u.lastCheck) });
    return t('upd.upToDate', { v: cur });
  };
  main.innerHTML = `
  <div class="view">
    ${viewHead('settings', 'nav.settings', 'set.sub')}
    <div class="settings-grid">
      <div class="set-card">
        <div class="set-head"><span class="sh-ic">${icon('palette',16)}</span>${esc(t('set.appearance'))}</div>
        <div class="set-body">
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.theme'))}</div></div>
            <div class="seg" id="setTheme">
              <button data-v="dark" class="${UI_PREFS.theme === 'dark' ? 'on' : ''}">${esc(t('set.theme.d'))}</button>
              <button data-v="light" class="${UI_PREFS.theme === 'light' ? 'on' : ''}">${esc(t('set.theme.l'))}</button>
              <button data-v="auto" class="${UI_PREFS.theme === 'auto' ? 'on' : ''}">${esc(t('set.theme.a'))}</button>
            </div>
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.accent'))}</div></div>
            <div class="swatches">
              ${ACCENTS.map(c => `<button class="swatch ${UI_PREFS.accent === c ? 'on' : ''}" data-acc="${c}" style="background:${c}" title="${c}"></button>`).join('')}
              <label class="swatch sw-custom" title="${esc(t('set.accent.custom'))}">${icon('palette',12)}<input type="color" id="setAccCustom" value="${UI_PREFS.accent}" style="position:absolute;inset:0;opacity:0;cursor:pointer" /></label>
            </div>
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.zoom'))}</div></div>
            <div class="input-range" style="min-width:240px">
              <input type="range" id="setZoom" min="0.8" max="1.3" step="0.05" value="${UI_PREFS.zoom}" />
              <output>${Math.round(UI_PREFS.zoom * 100)}%</output>
            </div>
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.motion'))}</div></div>
            <div class="seg" id="setMotion">
              <button data-v="1" class="${UI_PREFS.motion ? 'on' : ''}">${esc(t('set.motion.on'))}</button>
              <button data-v="0" class="${!UI_PREFS.motion ? 'on' : ''}">${esc(t('set.motion.off'))}</button>
            </div>
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.language'))}</div></div>
            <div class="seg" id="setLang">
              <button data-v="fa" class="${UI_PREFS.lang === 'fa' ? 'on' : ''}">${esc(t('set.lang.fa'))}</button>
              <button data-v="en" class="${UI_PREFS.lang === 'en' ? 'on' : ''}">${esc(t('set.lang.en'))}</button>
            </div>
          </div>
        </div>
      </div>

      <div class="set-card">
        <div class="set-head"><span class="sh-ic">${icon('network',16)}</span>${esc(t('set.gateway'))}</div>
        <div class="set-body">
          <div class="form-row">
            <div class="form-group"><label class="field-label">${esc(t('set.siteName'))}</label><input class="input" id="gsName" value="${esc(s.name || '')}" /></div>
            <div class="form-group"><label class="field-label">${esc(t('set.tagline'))}</label><input class="input" id="gsTagline" value="${esc(s.tagline || '')}" /></div>
          </div>
          <div class="form-row3">
            <div class="form-group"><label class="field-label">${esc(t('set.retention'))}</label><input class="input mono" type="number" min="1" max="365" id="gsRet" value="${s.logRetentionDays}" dir="ltr" /></div>
            <div class="form-group"><label class="field-label">${esc(t('set.maxAttempts'))}</label><input class="input mono" type="number" min="1" max="6" id="gsAtt" value="${s.maxAttempts}" dir="ltr" /></div>
            <div class="form-group"><label class="field-label">${esc(t('set.timeout'))}</label><input class="input mono" type="number" min="5000" max="600000" id="gsTimeout" value="${s.upstreamTimeoutMs}" dir="ltr" /></div>
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.session'))}</div></div>
            <input class="input mono" type="number" min="1" max="720" id="gsSession" value="${s.sessionHours}" style="width:100px" dir="ltr" />
            <button class="btn primary" id="gsSave">${icon('save',14)} ${esc(t('actions.save'))}</button>
          </div>
        </div>
      </div>

      <div class="set-card">
        <div class="set-head"><span class="sh-ic">${icon('exchange',16)}</span>${esc(t('set.routing'))}</div>
        <div class="set-body">
          <div class="sr-sub" style="margin:-6px 0 4px">${esc(t('set.routing.sub'))}</div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.routingMode'))}</div><div class="sr-sub">${esc(t('set.routingMode.sub'))}</div></div>
            <div class="seg" id="setRouting">
              <button data-v="smart" class="${s.routingMode !== 'weighted' ? 'on' : ''}">${esc(t('set.routing.smart'))}</button>
              <button data-v="weighted" class="${s.routingMode === 'weighted' ? 'on' : ''}">${esc(t('set.routing.weighted'))}</button>
            </div>
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.cooldown'))}</div><div class="sr-sub">${esc(t('set.cooldown.sub'))}</div></div>
            <input class="input mono" type="number" min="1" max="1440" id="gsCooldown" value="${s.cooldownMinutes ?? 1}" style="width:100px" dir="ltr" />
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.failThreshold'))}</div><div class="sr-sub">${esc(t('set.failThreshold.sub'))}</div></div>
            <input class="input mono" type="number" min="1" max="20" id="gsFail" value="${s.failThreshold ?? 3}" style="width:100px" dir="ltr" />
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.autoTest'))}</div><div class="sr-sub">${esc(t('set.autoTest.sub'))}</div></div>
            <div style="display:flex;align-items:center;gap:8px">
              <input class="input mono" type="number" min="0" max="168" id="gsAutoTest" value="${s.autoTestHours ?? 6}" style="width:80px" dir="ltr" />
              <span style="font-size:.72rem;color:var(--text3)">${esc(t('common.hours'))}</span>
            </div>
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.smartRouting'))}</div><div class="sr-sub">${esc(t('set.smartRouting.sub'))}</div></div>
            <div class="seg" id="setSmart">
              <button data-v="1" class="${s.smartRouting !== false ? 'on' : ''}">${esc(t('common.enabled'))}</button>
              <button data-v="0" class="${s.smartRouting === false ? 'on' : ''}">${esc(t('common.disabled'))}</button>
            </div>
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.smartStrict'))}</div><div class="sr-sub">${esc(t('set.smartStrict.sub'))}</div></div>
            <div class="seg" id="setStrict">
              <button data-v="1" class="${s.smartRouteStrict === true ? 'on' : ''}">${esc(t('set.strict.on'))}</button>
              <button data-v="0" class="${s.smartRouteStrict !== true ? 'on' : ''}">${esc(t('set.strict.off'))}</button>
            </div>
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.hedge'))}</div><div class="sr-sub">${esc(t('set.hedge.sub'))}</div></div>
            <div style="display:flex;align-items:center;gap:8px">
              <input class="input mono" type="number" min="0" max="5000" step="50" id="gsHedge" value="${s.hedgeMs ?? 0}" style="width:100px" dir="ltr" />
              <span style="font-size:.72rem;color:var(--text3)">ms</span>
            </div>
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.healthCheckNow'))}</div><div class="sr-sub">${esc(t('set.healthCheckNow.sub'))}</div></div>
            <button class="btn" id="gsHealthCheck">${icon('zap',14)} ${esc(t('prov.testKeys'))}</button>
          </div>
          <div class="set-row">
            <button class="btn primary" id="gsRoutingSave" style="margin-inline-start:auto">${icon('save',14)} ${esc(t('actions.save'))}</button>
          </div>
        </div>
      </div>

      <div class="set-card">
        <div class="set-head"><span class="sh-ic">${icon('zap',16)}</span>${esc(t('set.tokenSaver'))}</div>
        <div class="set-body">
          <div class="sr-sub" style="margin:-6px 0 4px">${esc(t('set.tokenSaver.sub'))}</div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.tokenSaver.mode'))}</div><div class="sr-sub">${esc(t('set.tokenSaver.modeSub'))}</div></div>
            <select class="input" id="gsTokenSaver" style="width:auto">
              ${['off','light','balanced','aggressive'].map(v => `<option value="${v}" ${(s.tokenSaver || 'balanced') === v ? 'selected' : ''}>${esc(t('ts.' + v))}</option>`).join('')}
            </select>
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.outputStyle'))}</div><div class="sr-sub">${esc(t('set.outputStyle.sub'))}</div></div>
            <select class="input" id="gsOutputStyle" style="width:auto">
              ${['off','concise','caveman','lazy'].map(v => `<option value="${v}" ${(s.outputStyle || 'off') === v ? 'selected' : ''}>${esc(t('os.' + v))}</option>`).join('')}
            </select>
          </div>
          <div class="set-row">
            <button class="btn primary" id="gsTokenSave" style="margin-inline-start:auto">${icon('save',14)} ${esc(t('actions.save'))}</button>
          </div>
        </div>
      </div>

      <div class="set-card">
        <div class="set-head"><span class="sh-ic">${icon('network',16)}</span>${esc(t('set.relay'))}</div>
        <div class="set-body">
          <div class="sr-sub" style="margin:-6px 0 4px">${esc(t('set.relay.sub'))}</div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.relay.enabled'))}</div><div class="sr-sub">${esc(t('set.relay.enabledSub'))}</div></div>
            <div class="seg" id="setRelay">
              <button data-v="1" class="${s.relayEnabled ? 'on' : ''}">${esc(t('common.enabled'))}</button>
              <button data-v="0" class="${!s.relayEnabled ? 'on' : ''}">${esc(t('common.disabled'))}</button>
            </div>
          </div>
          <div class="form-row">
            <div class="form-group"><label class="field-label">${esc(t('set.relay.url'))}</label><input class="input mono" id="gsRelayUrl" dir="ltr" placeholder="https://my-router.workers.dev" value="${esc(s.relayUrl || '')}" /></div>
            <div class="form-group"><label class="field-label">${esc(t('set.relay.token'))}</label><input class="input mono" id="gsRelayToken" dir="ltr" type="password" placeholder="RELAY_TOKEN" value="${esc(s.relayToken || '')}" /></div>
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.relay.test'))}</div><div class="sr-sub" id="relayTestRes">${esc(t('set.relay.testSub'))}</div></div>
            <div class="chipbar">
              <button class="btn" id="gsRelayTest">${icon('zap',14)} ${esc(t('set.relay.testBtn'))}</button>
              <button class="btn primary" id="gsRelaySave">${icon('save',14)} ${esc(t('actions.save'))}</button>
            </div>
          </div>
          <div class="kr-note">${icon('info',12)} ${esc(t('set.relay.proxyNote'))}</div>
        </div>
      </div>

      <div class="set-card">
        <div class="set-head"><span class="sh-ic">${icon('globe',16)}</span>${esc(t('set.publicSite'))}</div>
        <div class="set-body">
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.playground'))}</div><div class="sr-sub">${esc(t('set.playground.sub'))}</div></div>
            <div class="seg" id="setPg">
              <button data-v="1" class="${s.playgroundEnabled !== false ? 'on' : ''}">${esc(t('common.enabled'))}</button>
              <button data-v="0" class="${s.playgroundEnabled === false ? 'on' : ''}">${esc(t('common.disabled'))}</button>
            </div>
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.playgroundRpm'))}</div><div class="sr-sub">${esc(t('set.playgroundRpm.sub'))}</div></div>
            <input class="input mono" type="number" min="1" max="60" id="gsPgRpm" value="${s.playgroundRpm ?? 6}" style="width:100px" dir="ltr" />
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('set.publicStatus'))}</div><div class="sr-sub">${esc(t('set.publicStatus.sub'))}</div></div>
            <div class="seg" id="setStatus">
              <button data-v="1" class="${s.publicStatus !== false ? 'on' : ''}">${esc(t('common.enabled'))}</button>
              <button data-v="0" class="${s.publicStatus === false ? 'on' : ''}">${esc(t('common.disabled'))}</button>
            </div>
          </div>
          <div class="set-row">
            <button class="btn primary" id="gsPublicSave" style="margin-inline-start:auto">${icon('save',14)} ${esc(t('actions.save'))}</button>
          </div>
        </div>
      </div>

      <div class="set-card">
        <div class="set-head"><span class="sh-ic">${icon('shield',16)}</span>${esc(t('set.security'))}</div>
        <div class="set-body">
          ${STATE.passMode === 'env' ? `<div class="kr-note">${icon('info',12)} ${esc(t('set.envPass'))}</div>` : `
          <form id="passForm">
            <div class="form-row">
              <div class="form-group"><label class="field-label">${esc(t('set.passCurrent'))}</label><input class="input mono" type="password" id="pwCur" dir="ltr" autocomplete="current-password" /></div>
              <div class="form-group"><label class="field-label">${esc(t('set.passNew'))}</label><input class="input mono" type="password" id="pwNew" dir="ltr" autocomplete="new-password" /></div>
            </div>
            <button class="btn primary" type="submit">${icon('lock',14)} ${esc(t('set.changePass'))}</button>
          </form>`}
        </div>
      </div>

      <div class="set-card">
        <div class="set-head"><span class="sh-ic">${icon('save',16)}</span>${esc(t('set.backup'))}</div>
        <div class="set-body">
          <div class="sr-sub" style="margin:-6px 0 4px">${esc(t('set.backup.sub'))}</div>
          <div class="set-row">
            <button class="btn" id="setExport">${icon('download',14)} ${esc(t('set.export'))}</button>
            <button class="btn" id="setImport">${icon('upload',14)} ${esc(t('set.import'))}</button>
            <input type="file" id="setImportFile" accept="application/json" hidden />
          </div>
          <div class="divider"></div>
          <div class="sr-sub" style="margin:-6px 0 4px">${esc(t('set.apipad.sub'))}</div>
          <div class="set-row">
            <button class="btn" id="setImportApipad">${icon('upload',14)} ${esc(t('set.importApipad'))}</button>
            <input type="file" id="setApipadFile" accept=".json,.env,.txt,application/json,text/plain" hidden />
            <button class="btn ghost" id="setApipadPaste">${icon('pencil',14)} ${esc(t('set.importApipad.paste'))}</button>
          </div>
          <div class="divider"></div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title" style="color:var(--bad)">${esc(t('set.resetLogs'))}</div></div>
            <button class="btn danger" id="setResetLogs">${icon('trash',14)} ${esc(t('actions.delete'))}</button>
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title" style="color:var(--bad)">${esc(t('set.resetUsage'))}</div></div>
            <button class="btn danger" id="setResetUsage">${icon('refresh',14)} ${esc(t('actions.reset'))}</button>
          </div>
          <div class="set-row">
            <div class="sr-info"><div class="sr-title" style="color:var(--bad)">${esc(t('set.resetAll'))}</div></div>
            <button class="btn danger" id="setResetAll">${icon('alert',14)} ${esc(t('actions.reset'))}</button>
          </div>
        </div>
      </div>

      <div class="set-card">
        <div class="set-head"><span class="sh-ic">${icon('info',16)}</span>${esc(t('set.about'))}</div>
        <div class="set-body">
          <div class="sr-sub">${esc(t('set.about.body'))}</div>
          <div class="sr-sub mono">v${APP_VERSION} · ${sys && sys.runtime === 'node' ? 'Node.js ' + esc(sys.node || '') + ' · ' + esc(sys.platform || '') + '/' + esc(sys.arch || '') : 'Cloudflare Workers + D1'}</div>
          <div class="divider"></div>
          <div class="set-row">
            <div class="sr-info">
              <div class="sr-title">${esc(t('upd.title'))}</div>
              <div class="sr-sub" id="updStatus">${esc(updStatusText(sys))}</div>
            </div>
            <div class="chipbar">
              ${sys && sys.runtime === 'node' && sys.update ? `
                <button class="btn" id="updCheck">${icon('refresh',14)} ${esc(t('upd.check'))}</button>
                <button class="btn primary" id="updApply" style="${sys.update.available ? '' : 'display:none'}">${icon('download',14)} ${esc(t('upd.apply'))}</button>
              ` : ''}
            </div>
          </div>
          ${sys && sys.runtime === 'node' && sys.update ? `
          <div class="set-row">
            <div class="sr-info"><div class="sr-title">${esc(t('upd.auto'))}</div><div class="sr-sub">${esc(t('upd.autoSub'))}</div></div>
            <label class="check-row"><input type="checkbox" id="updAuto" ${sys.update.autoUpdate ? 'checked' : ''} ${sys.update.autoAllowed === false ? 'disabled' : ''} /> ${esc(t('common.enabled'))}</label>
          </div>` : ''}
          ${sys && sys.runtime === 'node' && !sys.update ? `<div class="kr-note">${icon('info',12)} ${esc(t('upd.disabled'))}</div>` : ''}
          ${sys && sys.runtime !== 'node' ? `<div class="kr-note">${icon('info',12)} ${esc(t('upd.workerNote'))}</div>` : ''}
          ${sys ? `<div class="divider"></div>
          <div class="kbd-row">${esc(t('sys.runtime'))} <span class="mono">${esc(sys.runtime)}${sys.memoryMb ? ' · ' + sys.memoryMb + 'MB' : ''}${sys.uptimeSec != null ? ' · ' + Math.round(sys.uptimeSec / 60) + 'm' : ''}</span></div>
          <div class="kbd-row">${esc(t('sys.proxy'))} <span class="mono" dir="ltr">${sys.proxy ? esc(sys.proxy.url) : esc(t('sys.direct'))}</span></div>
          <div class="kbd-row">${esc(t('sys.relay'))} <span class="mono" dir="ltr">${sys.relay && sys.relay.enabled ? esc(sys.relay.url) : esc(t('common.disabled'))}</span></div>
          <div class="kbd-row">${esc(t('sys.tunnel'))} <span class="mono" dir="ltr">${sys.tunnel && sys.tunnel.available ? (sys.tunnel.running ? esc(sys.tunnel.url || t('tunnel.running')) : esc(t('tunnel.stopped'))) : esc(t('sys.workerPublic'))}</span></div>` : ''}
          <div class="divider"></div>
          <div class="kbd-row">${esc(t('set.sc.palette'))} <span class="kbd">Ctrl K</span></div>
          <div class="kbd-row">${esc(t('set.sc.sidebar'))} <span class="kbd">Ctrl B</span></div>
          <div class="kbd-row">${esc(t('set.sc.views'))} <span class="kbd">1 – 9 / 0</span></div>
          <div class="kbd-row">${esc(t('set.sc.close'))} <span class="kbd">Esc</span></div>
        </div>
      </div>
    </div>
  </div>`;

  /* interactions */
  main.querySelectorAll('#setTheme button').forEach(b => b.onclick = () => { UI_PREFS.theme = b.dataset.v; savePrefs(); applyAppearance(); renderSettings(main); renderChrome(); });
  main.querySelectorAll('#setMotion button').forEach(b => b.onclick = () => { UI_PREFS.motion = b.dataset.v === '1'; savePrefs(); applyAppearance(); renderSettings(main); });
  main.querySelectorAll('#setLang button').forEach(b => b.onclick = () => { UI_PREFS.lang = b.dataset.v; savePrefs(); applyAppearance(); localizeStatic(); renderSettings(main); renderChrome(); });
  main.querySelectorAll('[data-acc]').forEach(b => b.onclick = () => { UI_PREFS.accent = b.dataset.acc; savePrefs(); applyAppearance(); renderSettings(main); });
  main.querySelector('#setAccCustom').oninput = e => { UI_PREFS.accent = e.target.value; savePrefs(); applyAppearance(); };
  main.querySelector('#setZoom').oninput = e => { UI_PREFS.zoom = +e.target.value; savePrefs(); applyAppearance(); e.target.nextElementSibling.value = Math.round(UI_PREFS.zoom * 100) + '%'; };
  main.querySelector('#gsSave').onclick = async () => {
    try {
      const j = await api('/settings', 'PUT', {
        name: main.querySelector('#gsName').value, tagline: main.querySelector('#gsTagline').value,
        logRetentionDays: +main.querySelector('#gsRet').value, maxAttempts: +main.querySelector('#gsAtt').value,
        upstreamTimeoutMs: +main.querySelector('#gsTimeout').value, sessionHours: +main.querySelector('#gsSession').value,
      });
      STATE.settings = j.settings; STATE.site = j.settings;
      toastDone(t('toast.saved')); renderChrome();
    } catch { toastErr(); }
  };
  /* routing & resilience */
  main.querySelectorAll('#setRouting button').forEach(b => b.onclick = () => {
    main.querySelectorAll('#setRouting button').forEach(x => x.classList.remove('on'));
    b.classList.add('on');
  });
  main.querySelectorAll('#setSmart button').forEach(b => b.onclick = () => {
    main.querySelectorAll('#setSmart button').forEach(x => x.classList.remove('on'));
    b.classList.add('on');
  });
  main.querySelectorAll('#setStrict button').forEach(b => b.onclick = () => {
    main.querySelectorAll('#setStrict button').forEach(x => x.classList.remove('on'));
    b.classList.add('on');
  });
  main.querySelector('#gsRoutingSave').onclick = async () => {
    try {
      const j = await api('/settings', 'PUT', {
        routingMode: (main.querySelector('#setRouting button.on') || {}).dataset ? main.querySelector('#setRouting button.on').dataset.v : 'smart',
        cooldownMinutes: +main.querySelector('#gsCooldown').value || 1,
        failThreshold: +main.querySelector('#gsFail').value || 3,
        autoTestHours: +main.querySelector('#gsAutoTest').value || 0,
        smartRouting: (main.querySelector('#setSmart button.on') || { dataset: { v: '1' } }).dataset.v === '1',
        smartRouteStrict: (main.querySelector('#setStrict button.on') || { dataset: { v: '0' } }).dataset.v === '1',
        hedgeMs: +main.querySelector('#gsHedge').value || 0,
      });
      STATE.settings = j.settings;
      toastDone(t('toast.saved'));
    } catch { toastErr(); }
  };
  main.querySelector('#gsTokenSave').onclick = async () => {
    try {
      const j = await api('/settings', 'PUT', {
        tokenSaver: main.querySelector('#gsTokenSaver').value,
        outputStyle: main.querySelector('#gsOutputStyle').value,
      });
      STATE.settings = j.settings;
      toastDone(t('toast.saved'));
    } catch { toastErr(); }
  };
  main.querySelectorAll('#setRelay button').forEach(b => b.onclick = () => {
    main.querySelectorAll('#setRelay button').forEach(x => x.classList.remove('on'));
    b.classList.add('on');
  });
  main.querySelector('#gsRelaySave').onclick = async () => {
    try {
      const j = await api('/settings', 'PUT', {
        relayEnabled: main.querySelector('#setRelay button.on').dataset.v === '1',
        relayUrl: main.querySelector('#gsRelayUrl').value.trim(),
        relayToken: main.querySelector('#gsRelayToken').value.trim(),
      });
      STATE.settings = j.settings;
      toastDone(t('toast.saved'));
    } catch { toastErr(); }
  };
  main.querySelector('#gsRelayTest').onclick = async () => {
    const btn = main.querySelector('#gsRelayTest');
    const out = main.querySelector('#relayTestRes');
    btn.classList.add('testing');
    out.textContent = t('common.loading');
    try {
      const r = await api('/relay/test', 'POST', {
        url: main.querySelector('#gsRelayUrl').value.trim(),
        token: main.querySelector('#gsRelayToken').value.trim(),
      });
      if (r.ok) { out.textContent = t('set.relay.testOk', { ms: r.latency }); toastDone(t('set.relay.testOk', { ms: r.latency })); }
      else { out.textContent = (r.error || ('HTTP ' + r.status)); toastErr(r.error || ('HTTP ' + r.status)); }
    } catch (e) { out.textContent = t('toast.error'); toastErr(e.data && e.data.error); }
    finally { btn.classList.remove('testing'); }
  };
  main.querySelector('#gsHealthCheck').onclick = async () => {
    const el = toast(t('prov.testAllRun', { n: STATE.providers.length }), { type: 'info', icon: 'zap', timeout: 0 });
    try {
      await api('/health-check', 'POST', {});
      el.remove();
      toastDone(t('set.healthCheck.done'));
      await loadProviders(); renderChrome();
    } catch { el.remove(); toastErr(); }
  };
  /* public site */
  main.querySelectorAll('#setPg button').forEach(b => b.onclick = () => {
    main.querySelectorAll('#setPg button').forEach(x => x.classList.remove('on'));
    b.classList.add('on');
  });
  main.querySelectorAll('#setStatus button').forEach(b => b.onclick = () => {
    main.querySelectorAll('#setStatus button').forEach(x => x.classList.remove('on'));
    b.classList.add('on');
  });
  main.querySelector('#gsPublicSave').onclick = async () => {
    try {
      const j = await api('/settings', 'PUT', {
        playgroundEnabled: main.querySelector('#setPg button.on').dataset.v === '1',
        playgroundRpm: +main.querySelector('#gsPgRpm').value || 6,
        publicStatus: main.querySelector('#setStatus button.on').dataset.v === '1',
      });
      STATE.settings = j.settings;
      toastDone(t('toast.saved'));
    } catch { toastErr(); }
  };
  /* ApiPad import */
  const importApipad = async (raw) => {
    try {
      const r = await api('/import-apipad', 'POST', { raw });
      toastDone(t('set.apipad.done', { p: r.providers || 0, k: r.keys || 0 }));
      await loadProviders(); renderChrome();
      if (RT.view === 'providers') renderProvidersInner($('#main'));
    } catch (e) {
      const map = { empty_input: t('set.apipad.err.empty'), unrecognized_json: t('set.apipad.err.format'), no_keys_found: t('set.apipad.err.noKeys') };
      toast(map[e.data && e.data.error] || t('set.apipad.err.format'), { type: 'bad', icon: 'alert' });
    }
  };
  main.querySelector('#setImportApipad').onclick = () => main.querySelector('#setApipadFile').click();
  main.querySelector('#setApipadFile').onchange = async e => {
    const file = e.target.files[0];
    if (!file) return;
    if (!(await confirmDialog({ text: esc(t('set.apipad.confirm')), danger: false }))) { e.target.value = ''; return; }
    await importApipad(await file.text());
    e.target.value = '';
  };
  main.querySelector('#setApipadPaste').onclick = () => {
    const html = `
      <div class="modal-head">
        <span class="mh-ic">${icon('upload',18)}</span>
        <div><div class="modal-title">${esc(t('set.importApipad.paste'))}</div><div class="modal-sub">${esc(t('set.apipad.pasteHint'))}</div></div>
        <button class="icon-btn modal-x">${icon('x',14)}</button>
      </div>
      <div class="modal-body">
        <textarea class="input mono" id="apipadRaw" dir="ltr" rows="12" style="width:100%;font-size:.72rem;min-height:200px" placeholder='{"app":"apipad","version":2,"providers":[…]}'></textarea>
      </div>
      <div class="modal-acts">
        <button class="btn" id="apCancel">${icon('x',14)} ${esc(t('actions.cancel'))}</button>
        <button class="btn primary" id="apGo">${icon('check',14)} ${esc(t('actions.import'))}</button>
      </div>`;
    const bd = openModal(html, true);
    bd.querySelector('#apCancel').onclick = closeModal;
    bd.querySelector('#apGo').onclick = async () => {
      const raw = bd.querySelector('#apipadRaw').value.trim();
      if (!raw) { toastErr(t('set.apipad.err.empty')); return; }
      closeModal();
      await importApipad(raw);
    };
  };
  const pf = main.querySelector('#passForm');
  if (pf) pf.onsubmit = async e => {
    e.preventDefault();
    try {
      await api('/settings/change-password', 'POST', { current: pf.querySelector('#pwCur').value, next: pf.querySelector('#pwNew').value });
      toastDone(t('set.passSaved')); pf.reset();
    } catch (err) {
      toastErr(err.data && err.data.error === 'wrong_current' ? t('set.passWrong') : err.data && err.data.error === 'too_short' ? t('set.passShort') : undefined);
    }
  };
  main.querySelector('#setExport').onclick = exportBackup;
  main.querySelector('#setImport').onclick = () => main.querySelector('#setImportFile').click();
  main.querySelector('#setImportFile').onchange = async e => {
    const file = e.target.files[0];
    if (!file) return;
    try {
      const j = JSON.parse(await file.text());
      if (!(await confirmDialog({ text: esc(t('set.confirmImport')), danger: true }))) return;
      const r = await api('/import', 'POST', j);
      toastDone(t('set.imported') + ' (' + r.providers + ' P / ' + r.keys + ' K)');
      await loadProviders(); await loadKeys(); renderChrome(); setView('dashboard');
    } catch { toastErr(t('set.importBad')); }
  };
  main.querySelector('#setResetLogs').onclick = async () => {
    if (await confirmDialog({ text: esc(t('logs.confirmClear')), danger: true })) { try { await api('/reset', 'POST', { scope: 'logs' }); toastDone(t('set.reset.done')); } catch { toastErr(); } }
  };
  main.querySelector('#setResetUsage').onclick = async () => {
    if (await confirmDialog({ text: esc(t('set.resetUsage')) + ' ?', danger: true })) { try { await api('/reset', 'POST', { scope: 'usage-only' }); toastDone(t('set.reset.done')); await loadKeys(); } catch { toastErr(); } }
  };
  main.querySelector('#setResetAll').onclick = async () => {
    if (await confirmDialog({ text: esc(t('set.resetAll.confirm')), danger: true })) {
      try { await api('/reset', 'POST', { scope: 'everything' }); toastDone(t('set.reset.done')); location.href = '/admin'; } catch { toastErr(); }
    }
  };
  /* self-update */
  const updStatusEl = main.querySelector('#updStatus');
  const updApplyBtn = main.querySelector('#updApply');
  const showUpd = (u) => {
    if (!updStatusEl || !u) return;
    updStatusEl.textContent = updStatusText({ update: u });
    if (updApplyBtn) updApplyBtn.style.display = u.available ? '' : 'none';
  };
  const updCheckBtn = main.querySelector('#updCheck');
  if (updCheckBtn) updCheckBtn.onclick = async () => {
    updCheckBtn.disabled = true;
    if (updStatusEl) updStatusEl.textContent = t('upd.checking');
    try {
      const u = await api('/update', 'POST', { action: 'check' });
      showUpd(u);
      if (u.lastError) toast(t('upd.error', { e: u.lastError }), { type: 'bad', icon: 'alert' });
      else if (u.available && u.latest) toast(t('upd.available', { v: u.latest.version || '?' }), { type: 'info', icon: 'download' });
      else toastDone(t('upd.checkDone'));
    } catch { toastErr(); }
    updCheckBtn.disabled = false;
  };
  if (updApplyBtn) updApplyBtn.onclick = async () => {
    const u = sys && sys.update;
    const ver = (u && u.latest && u.latest.version) || '';
    if (!(await confirmDialog({ text: esc(t('upd.confirm', { v: ver })), danger: false }))) return;
    updApplyBtn.disabled = true;
    if (updStatusEl) updStatusEl.textContent = t('upd.applying');
    try {
      const r = await api('/update', 'POST', { action: 'apply' });
      if (r.restarted) {
        toast(t('upd.restarting'), { type: 'info', icon: 'refresh', timeout: 0 });
        for (let i = 0; i < 30; i++) {
          await new Promise(res => setTimeout(res, 1000));
          try { const h = await fetch('/healthz'); if (h.ok) { location.reload(); return; } } catch { }
        }
        location.reload();
      } else {
        showUpd(r);
        toastDone(r.updated ? t('upd.updated', { v: ver }) : t('upd.checkDone'));
      }
    } catch {
      /* the server may restart before answering — wait for it and reload */
      toast(t('upd.restarting'), { type: 'info', icon: 'refresh', timeout: 0 });
      for (let i = 0; i < 30; i++) {
        await new Promise(res => setTimeout(res, 1000));
        try { const h = await fetch('/healthz'); if (h.ok) { location.reload(); return; } } catch { }
      }
      toastErr();
      updApplyBtn.disabled = false;
    }
  };
  const updAutoEl = main.querySelector('#updAuto');
  if (updAutoEl) updAutoEl.onchange = async () => {
    try {
      const u = await api('/update', 'POST', { action: 'config', autoUpdate: updAutoEl.checked });
      showUpd(u);
      toastDone(updAutoEl.checked ? t('upd.autoOn') : t('upd.autoOff'));
    } catch { toastErr(); updAutoEl.checked = !updAutoEl.checked; }
  };
}

/* ==================== PALETTE ==================== */
let paletteState = { sel: 0, items: [] };
function closePalette() { const b = $('.palette-backdrop'); if (b) b.remove(); $('#searchInput').value = ''; }
function paletteActions() {
  return [
    { ic: 'layers', label: t('prov.new'), hint: 'N P', act: () => openProviderModal() },
    { ic: 'keys', label: t('keys.new'), hint: 'N K', act: () => openKeyModal() },
    { ic: 'zap', label: t('actions.testAll'), act: () => testAllProviders() },
    { ic: 'download', label: t('set.export'), act: () => exportBackup() },
    { ic: 'upload', label: t('set.import'), act: () => setView('settings') },
    { ic: 'sun', label: t('set.theme.d') + '/' + t('set.theme.l'), act: () => { UI_PREFS.theme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'; savePrefs(); applyAppearance(); renderChrome(); } },
    { ic: 'globe', label: UI_PREFS.lang === 'fa' ? 'English' : 'فارسی', act: () => { UI_PREFS.lang = UI_PREFS.lang === 'fa' ? 'en' : 'fa'; savePrefs(); applyAppearance(); localizeStatic(); renderChrome(); setView(RT.view); } },
    { ic: 'off', label: t('act.logout'), act: async () => { try { await api('/logout', 'POST', {}); } catch {} location.href = '/admin'; } },
  ];
}
function openPalette(prefill) {
  $$('.palette-backdrop').forEach(b => b.remove());
  const bd = document.createElement('div');
  bd.className = 'palette-backdrop';
  bd.innerHTML = `
    <div class="palette">
      <div class="palette-input">${icon('search',16)}<input id="palQ" placeholder="${esc(t('palette.placeholder'))}" /></div>
      <div class="palette-list" id="palList"></div>
    </div>`;
  $('#paletteRoot').appendChild(bd);
  const qEl = bd.querySelector('#palQ');
  qEl.value = prefill || '';
  const drawList = () => {
    const q = qEl.value.trim().toLowerCase();
    const acts = paletteActions().map(a => ({ type: 'action', ...a }));
    const views = VIEWS.map(v => ({ type: 'view', ic: { dashboard:'dashboard', providers:'layers', models:'model', combos:'exchange', keys:'keys', logs:'list', usage:'chart', docs:'book', workersai:'sparkle', agents:'server', settings:'settings' }[v] || 'chart', label: t('nav.' + v), view: v }));
    const provs = STATE.providers.map(p => ({ type: 'prov', ic: 'layers', label: t('nav.providers') + ' › ' + p.name, view: 'providers', id: p.id }));
    const keys = STATE.keys.map(k => ({ type: 'key', ic: 'keys', label: t('nav.keys') + ' › ' + k.name, view: 'keys', id: k.id }));
    let items = [...acts, ...views, ...provs, ...keys];
    if (q) items = items.filter(it => it.label.toLowerCase().includes(q));
    paletteState.items = items.slice(0, 30);
    paletteState.sel = 0;
    const listEl = bd.querySelector('#palList');
    listEl.innerHTML = paletteState.items.length
      ? paletteState.items.map((it, i) => `
        <div class="pi ${i === 0 ? 'sel' : ''}" data-i="${i}">
          <span class="pi-ic">${icon(it.ic,13)}</span><b>${esc(it.label)}</b>
          ${it.hint ? `<span class="pi-hint">${esc(it.hint)}</span>` : ''}
        </div>`).join('')
      : `<div class="palette-empty">${esc(t('palette.empty'))}</div>`;
    listEl.querySelectorAll('.pi').forEach(el => {
      el.onclick = () => runPalette(+el.dataset.i);
      el.onpointerenter = () => { paletteState.sel = +el.dataset.i; updatePalSel(); };
    });
  };
  const updatePalSel = () => {
    bd.querySelectorAll('.pi').forEach((el, i) => el.classList.toggle('sel', i === paletteState.sel));
  };
  const runPalette = i => {
    const it = paletteState.items[i];
    if (!it) return;
    closePalette();
    if (it.type === 'action') it.act();
    else {
      setView(it.view);
      if (it.id) setTimeout(() => {
        const el = document.querySelector(`[data-id="${it.id}"], [data-key="${it.id}"]`);
        if (el) { el.classList.remove('collapsed'); el.scrollIntoView({ behavior: 'smooth', block: 'center' }); }
      }, 150);
    }
  };
  qEl.oninput = drawList;
  qEl.onkeydown = e => {
    if (e.key === 'ArrowDown') { paletteState.sel = Math.min(paletteState.items.length - 1, paletteState.sel + 1); updatePalSel(); e.preventDefault(); }
    else if (e.key === 'ArrowUp') { paletteState.sel = Math.max(0, paletteState.sel - 1); updatePalSel(); e.preventDefault(); }
    else if (e.key === 'Enter') { runPalette(paletteState.sel); e.preventDefault(); }
    else if (e.key === 'Escape') closePalette();
  };
  bd.onclick = e => { if (e.target === bd) closePalette(); };
  drawList();
  qEl.focus();
}

/* ==================== INIT ==================== */
function bindChrome() {
  $$('#nav .nav-item').forEach(b => b.onclick = () => setView(b.dataset.view));
  $('#btnSidebar').onclick = toggleSidebar;
  $('#btnTheme').onclick = () => { UI_PREFS.theme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'; savePrefs(); applyAppearance(); renderChrome(); };
  $('#btnLang').onclick = () => { UI_PREFS.lang = UI_PREFS.lang === 'fa' ? 'en' : 'fa'; savePrefs(); applyAppearance(); localizeStatic(); renderChrome(); setView(RT.view); };
  $('#btnLogout').onclick = async () => { try { await api('/logout', 'POST', {}); } catch {} location.href = '/admin'; };
  $('#btnPalette').onclick = () => openPalette();
  $('#btnBell').onclick = e => { e.stopPropagation(); renderBellMenu($('#btnBell')); };
  $('#btnAdd').onclick = e => { e.stopPropagation(); renderAddMenu($('#btnAdd')); };
  const searchInput = $('#searchInput');
  /* typing in the topbar search opens the palette with the query; Ctrl+K also opens it */
  searchInput.addEventListener('keydown', e => {
    if (e.key === 'Enter' || searchInput.value.length > 0) { e.preventDefault(); openPalette(searchInput.value); }
  });
  searchInput.addEventListener('input', debounce(() => openPalette(searchInput.value), 350));
  $('#authForm').onsubmit = handleAuthSubmit;

  window.addEventListener('hashchange', () => {
    const v = (location.hash || '').replace(/^#\//, '');
    if (STATE.authed && v && v !== RT.view) setView(v);
  });

  document.addEventListener('keydown', e => {
    const k = e.key.toLowerCase();
    if ((e.ctrlKey || e.metaKey) && k === 'k') { e.preventDefault(); openPalette($('#searchInput').value); return; }
    if ((e.ctrlKey || e.metaKey) && k === 'b') { e.preventDefault(); toggleSidebar(); return; }
    if ((e.ctrlKey || e.metaKey) && k === 'f') { e.preventDefault(); $('#searchInput').focus(); return; }
    if ($('.palette-backdrop') && e.key === 'Escape') { closePalette(); return; }
    if ($('.modal-backdrop') && e.key === 'Escape') { closeModal(); return; }
    if ($('.ctxmenu') && e.key === 'Escape') { closeMenus(); return; }
    if (e.target.matches('input,textarea,select')) return;
    if (e.key >= '1' && e.key <= '9') {
      const v = VIEWS[+e.key - 1];
      if (v) setView(v);
    } else if (e.key === '0') {
      setView(VIEWS[9]);
    }
  });
}

async function init() {
  applyAppearance();
  $('#authLogo').innerHTML = icon('logo');
  bindChrome();
  localizeStatic();
  /* bootstrap state */
  let st;
  try {
    st = await fetch('/api/admin/state', { credentials: 'same-origin' }).then(r => r.json());
  } catch {
    showAuth('login');
    toast(t('login.err.generic'), { type: 'bad', icon: 'alert', timeout: 0 });
    return;
  }
  if (!st || !st.ok) {
    document.body.innerHTML = `<div style="display:grid;place-items:center;min-height:100vh;padding:20px">
      <div class="auth-card" style="max-width:520px">
        <h2 style="margin-bottom:10px">D1 binding missing</h2>
        <p style="color:var(--text3);font-size:.85rem;line-height:2;direction:ltr;text-align:left">${esc(st && st.message || 'DB binding not found.')}</p>
      </div></div>`;
    return;
  }
  STATE.site = st.site || STATE.site;
  STATE.passMode = st.passMode || 'stored';
  STATE.needSetup = !!st.needSetup;
  renderChrome();
  if (st.needSetup) { showAuth('setup'); return; }
  try {
    await api('/me');
    STATE.authed = true;
    await boot();
  } catch {
    showAuth('login');
  }
}
document.addEventListener('DOMContentLoaded', init);
