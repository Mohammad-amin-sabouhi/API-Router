/* ============ API Router admin — core, chrome, auth, dashboard ============ */
'use strict';

/* ---------- tiny helpers ---------- */
const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const esc = v => String(v ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
const uid = () => (crypto.randomUUID ? crypto.randomUUID().replace(/-/g,'').slice(0,12) : Date.now().toString(36)+Math.random().toString(36).slice(2,10));
const debounce = (fn, ms) => { let h; return (...a) => { clearTimeout(h); h = setTimeout(() => fn(...a), ms); }; };
const nowISO = () => new Date().toISOString();

/* ---------- local prefs ---------- */
const PREFS_KEY = 'gatepad.prefs.v1';
const DEFAULT_PREFS = { lang:'fa', theme:'dark', accent:'#6d5cff', zoom:1, motion:true, sidebar:'full', collapsed:[] };
let UI_PREFS = { ...DEFAULT_PREFS, ...(jsonLS(PREFS_KEY) || {}) };
function jsonLS(k, v) { try { if (v === undefined) return JSON.parse(localStorage.getItem(k)); localStorage.setItem(k, JSON.stringify(v)); } catch { return null; } }
function savePrefs() { jsonLS(PREFS_KEY, UI_PREFS); }

/* ---------- global state ---------- */
const APP_VERSION = '3.3.0';
let STATE = {
  authed: false, needSetup: false, passMode: 'stored',
  site: { name: 'API Router', tagline: '' },
  providers: [], keys: [], models: [], overrides: {},
  stats: null, logs: null, logsFilters: { page: 1, perPage: 20 },
  settings: null, leaderboard: null,
};
const RT = { view: 'dashboard', range: 14, usageGroup: 'key', loading: new Set() };

/* ---------- i18n helpers ---------- */
const LOCALE = () => LOCALES[UI_PREFS.lang] || 'fa-IR';
function fmtNum(n) { try { return new Intl.NumberFormat(LOCALE()).format(Number(n)||0); } catch { return String(n||0); } }
function fmtCost(n, digits) {
  const v = Number(n)||0;
  const d = digits != null ? digits : (Math.abs(v) >= 1 ? 2 : 4);
  try { return new Intl.NumberFormat('en-US', { minimumFractionDigits: d, maximumFractionDigits: d }).format(v); } catch { return v.toFixed(d); }
}
function fmtDate(iso) {
  if (!iso) return t('common.none');
  try { return new Intl.DateTimeFormat(LOCALE(), { year:'numeric', month:'short', day:'numeric' }).format(new Date(iso)); } catch { return ''; }
}
function fmtDateTime(iso) {
  if (!iso) return t('common.none');
  try { return new Intl.DateTimeFormat(LOCALE(), { year:'2-digit', month:'2-digit', day:'2-digit', hour:'2-digit', minute:'2-digit' }).format(new Date(iso)); } catch { return ''; }
}
function relTime(iso) {
  if (!iso) return '';
  const d = Date.now() - new Date(iso).getTime();
  if (d < 60e3) return t('date.now');
  if (d < 3600e3) return t('date.min', { n: Math.max(1, Math.floor(d/60e3)) });
  if (d < 86400e3) return t('date.hour', { n: Math.floor(d/3600e3) });
  if (d < 30*86400e3) return t('date.day', { n: Math.floor(d/86400e3) });
  return fmtDate(iso);
}
function dayLabel(day) {
  try {
    const d = new Date(day + 'T12:00:00');
    return new Intl.DateTimeFormat(LOCALE(), { month: 'short', day: 'numeric' }).format(d);
  } catch { return day; }
}

/* ---------- copy ---------- */
async function copyText(txt) {
  if (!txt) return false;
  try { await navigator.clipboard.writeText(txt); return true; }
  catch {
    try {
      const ta = document.createElement('textarea');
      ta.value = txt; ta.style.cssText = 'position:fixed;opacity:0;top:-999px';
      document.body.appendChild(ta); ta.select();
      const ok = document.execCommand('copy');
      ta.remove(); return ok;
    } catch { return false; }
  }
}

/* ---------- API ---------- */
async function api(path, method, body) {
  try {
    const res = await fetch('/api/admin' + path, {
      method: method || 'GET',
      headers: { 'Content-Type': 'application/json', 'X-API-Panel-Admin': '1' },
      credentials: 'same-origin',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (res.status === 401) { showAuth('login'); throw new Error('unauthorized'); }
    const j = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(j.error || ('HTTP ' + res.status));
      err.data = j; err.status = res.status;
      throw err;
    }
    return j;
  } catch (e) {
    if (e.message === 'unauthorized' || e.message === 'Failed to fetch' && false) throw e;
    if (e.name === 'TypeError') { toast(t('toast.netError'), { type:'bad', icon:'alert' }); throw e; }
    throw e;
  }
}

/* ---------- toasts ---------- */
function toast(msg, opts = {}) {
  const root = $('#toastRoot');
  const el = document.createElement('div');
  el.className = 'toast ' + (opts.type || 'info');
  el.innerHTML = `<span class="t-ic">${icon(opts.icon || 'info', 13)}</span><span class="t-txt">${esc(msg)}</span><button class="t-x">${icon('x', 11)}</button>`;
  root.appendChild(el);
  const close = () => { el.classList.add('out'); setTimeout(() => el.remove(), 260); };
  el.querySelector('.t-x').onclick = close;
  if (opts.timeout !== 0) setTimeout(close, opts.timeout || 3400);
  return el;
}
function toastDone(msg) { toast(msg, { type: 'ok', icon: 'check' }); }
function toastErr(msg) { toast(msg || t('toast.error'), { type: 'bad', icon: 'alert' }); }

/* ---------- confirm modal ---------- */
function confirmDialog({ title, text, okLabel, danger, icon: ic }) {
  return new Promise(resolve => {
    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';
    backdrop.innerHTML = `
      <div class="modal" style="max-width:420px">
        <div class="modal-body" style="padding-top:22px">
          <div class="confirm-ic">${icon(ic || 'alert', 23)}</div>
          <div class="confirm-text">${text}</div>
        </div>
        <div class="modal-acts">
          <button class="btn" data-act="no">${icon('x',14)} ${esc(t('actions.cancel'))}</button>
          <button class="btn ${danger === false ? 'primary' : 'danger'}" data-act="yes">${icon('check',14)} ${esc(okLabel || t('confirm.del'))}</button>
        </div>
      </div>`;
    document.body.appendChild(backdrop);
    const done = v => { backdrop.remove(); resolve(v); };
    backdrop.querySelector('[data-act="no"]').onclick = () => done(false);
    backdrop.querySelector('[data-act="yes"]').onclick = () => done(true);
    backdrop.onclick = e => { if (e.target === backdrop) done(false); };
  });
}
function closeModal() { const b = $('.modal-backdrop'); if (b) b.remove(); }
function openModal(html, wide) {
  closeModal();
  const backdrop = document.createElement('div');
  backdrop.className = 'modal-backdrop';
  backdrop.innerHTML = `<div class="modal ${wide ? 'wide' : ''}">${html}</div>`;
  document.body.appendChild(backdrop);
  backdrop.onclick = e => { if (e.target === backdrop) closeModal(); };
  const x = backdrop.querySelector('.modal-x');
  if (x) x.onclick = closeModal;
  return backdrop;
}

/* ---------- appearance ---------- */
function hexLum(hex) {
  const m = /^#?([0-9a-f]{6})$/i.exec(hex || ''); if (!m) return 0;
  const n = parseInt(m[1], 16);
  const f = c => { c/=255; return c<=.03928 ? c/12.92 : Math.pow((c+.055)/1.055, 2.4); };
  return .2126*f((n>>16)&255) + .7152*f((n>>8)&255) + .0722*f(n&255);
}
function applyAppearance() {
  let theme = UI_PREFS.theme;
  if (theme === 'auto') theme = matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  const root = document.documentElement;
  root.dataset.theme = theme;
  root.dataset.motion = UI_PREFS.motion ? 'on' : 'off';
  root.lang = UI_PREFS.lang;
  root.dir = UI_PREFS.lang === 'fa' ? 'rtl' : 'ltr';
  root.style.setProperty('--accent', UI_PREFS.accent || '#6d5cff');
  root.style.setProperty('--on-accent', hexLum(UI_PREFS.accent) > .55 ? '#0d1020' : '#ffffff');
  root.style.fontSize = Math.round(16 * (UI_PREFS.zoom || 1)) + 'px';
}
matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => { if (UI_PREFS.theme === 'auto') applyAppearance(); });

/* ---------- auth ---------- */
function showAuth(mode) {
  STATE.authed = false;
  const ov = $('#authOverlay'), app = $('#appRoot');
  app.hidden = true; ov.hidden = false;
  $('#authLogo').innerHTML = icon('logo');
  const errEl = $('#authError'); errEl.hidden = true;
  const passEl = $('#authPass'); passEl.value = '';
  if (mode === 'setup') {
    $('#authTitle').textContent = t('setup.title');
    $('#authSub').textContent = t('setup.sub');
    $('#authBtn').textContent = t('setup.btn');
  } else {
    $('#authTitle').textContent = t('login.title');
    $('#authSub').textContent = STATE.passMode === 'env' ? t('setup.envNote') : t('login.sub');
    $('#authBtn').textContent = t('login.btn');
  }
  ov.dataset.mode = mode;
  setTimeout(() => passEl.focus(), 60);
}
function hideAuth() { $('#authOverlay').hidden = true; $('#appRoot').hidden = false; }

async function handleAuthSubmit(e) {
  e.preventDefault();
  const ov = $('#authOverlay');
  const mode = ov.dataset.mode || 'login';
  const pass = $('#authPass').value;
  const errEl = $('#authError');
  const btn = $('#authBtn');
  btn.disabled = true;
  try {
    let j;
    if (mode === 'setup') {
      if (pass.length < 8) { errEl.textContent = t('setup.short'); errEl.hidden = false; return; }
      j = await api('/setup', 'POST', { password: pass });
    } else {
      j = await api('/login', 'POST', { password: pass });
    }
    STATE.authed = true;
    await boot();
  } catch (err) {
    errEl.textContent = err.data && err.data.error === 'rate_limited' ? t('login.locked')
      : err.data && err.data.error === 'wrong_password' ? t('login.wrong')
      : err.data && err.data.error === 'too_short' ? t('setup.short')
      : (err.message === 'unauthorized' ? '' : t('login.err.generic'));
    if (errEl.textContent) errEl.hidden = false;
    $('#authForm').classList.add('shake');
    setTimeout(() => $('#authForm').classList.remove('shake'), 420);
  } finally { btn.disabled = false; }
}

/* ---------- bootstrap ---------- */
async function boot() {
  hideAuth();
  renderChrome();
  await Promise.all([loadProviders(), loadKeys()]);
  setView(RT.view || 'dashboard');
}

async function loadProviders() {
  const j = await api('/providers');
  STATE.providers = j.providers || [];
}
async function loadKeys() {
  const j = await api('/keys');
  STATE.keys = j.keys || [];
}
async function loadSettings() {
  const j = await api('/settings');
  STATE.settings = j.settings || {};
  STATE.passMode = j.passMode || 'stored';
}

/* ---------- chrome ---------- */
function statusDotCls(st) { return st === 'valid' ? 'ok' : st === 'invalid' ? 'bad' : st === 'warn' ? 'warn' : 'idle'; }

function computeNotifs() {
  const out = [];
  const USAGE_WARN = 80, USAGE_CRIT = 95;
  for (const k of STATE.keys) {
    const parts = [];
    if (k.quotaUsd > 0) {
      const p = Math.min(100, Math.round(k.usedUsd / k.quotaUsd * 100));
      if (p >= 100) parts.push({ level: 'bad', msg: t('notif.quotaDone', { label: k.name }) });
      else if (p >= USAGE_CRIT) parts.push({ level: 'bad', msg: t('notif.quotaCritical', { label: k.name, p }) });
      else if (p >= USAGE_WARN) parts.push({ level: 'warn', msg: t('notif.quotaWarn', { label: k.name, p }) });
    }
    if (k.quotaTokens > 0) {
      const p = Math.min(100, Math.round(k.usedTokens / k.quotaTokens * 100));
      if (p >= 100) parts.push({ level: 'bad', msg: t('notif.quotaDone', { label: k.name }) });
      else if (p >= USAGE_CRIT) parts.push({ level: 'bad', msg: t('notif.quotaCritical', { label: k.name, p }) });
      else if (p >= USAGE_WARN) parts.push({ level: 'warn', msg: t('notif.quotaWarn', { label: k.name, p }) });
    }
    if (k.expiresAt) {
      const days = Math.ceil((new Date(k.expiresAt + (String(k.expiresAt).length === 10 ? 'T23:59:59' : '')).getTime() - Date.now()) / 86400000);
      if (days < 0) parts.push({ level: 'bad', msg: t('notif.expired', { label: k.name }) });
      else if (days <= 3) parts.push({ level: 'bad', msg: t('notif.expiryWarn', { label: k.name, d: days }) });
      else if (days <= 14) parts.push({ level: 'warn', msg: t('notif.expiryWarn', { label: k.name, d: days }) });
    }
    for (const p of parts) out.push({ ...p, go: 'keys' });
  }
  for (const p of STATE.providers) {
    if (p.status === 'invalid') out.push({ level: 'bad', msg: t('notif.invalidChannel', { name: p.name }), go: 'providers' });
  }
  return out;
}

function renderChrome() {
  /* brand */
  $('#brandLogo').innerHTML = icon('logo');
  $('#brandName').textContent = (STATE.site.name || 'API Router').toUpperCase();
  $('#brandVer').textContent = 'v' + APP_VERSION;
  $('#stVer').textContent = APP_VERSION;
  /* sidebar stats */
  const nValid = STATE.providers.filter(p => p.status === 'valid' || p.status === 'warn').length;
  const nInvalid = STATE.providers.filter(p => p.status === 'invalid').length;
  const nKeysActive = STATE.keys.filter(k => k.enabled).length;
  $('#sideStats').innerHTML = `
    <div class="ss-row"><span class="ss-dot" style="background:var(--ok)"></span>${esc(t('st.valid'))}<span class="ss-num">${nValid}</span></div>
    <div class="ss-row"><span class="ss-dot" style="background:var(--bad)"></span>${esc(t('st.invalid'))}<span class="ss-num">${nInvalid}</span></div>
    <div class="ss-row"><span class="ss-dot" style="background:var(--idle)"></span>${esc(t('nav.keys'))}<span class="ss-num">${nKeysActive}</span></div>`;
  /* statusbar */
  $('#stMode').innerHTML = esc(t('status.connected'));
  $('#stCounts').textContent = `${STATE.providers.length} ${t('common.provider')} · ${STATE.keys.length} ${t('common.key')}`;
  $('#stDot').style.background = 'var(--ok)';
  /* buttons */
  const themeBtn = $('#btnTheme');
  themeBtn.innerHTML = icon(document.documentElement.dataset.theme === 'dark' ? 'sun' : 'moon');
  const langBtn = $('#btnLang');
  langBtn.innerHTML = icon('globe');
  $('#btnLogout').innerHTML = icon('off');
  $('#btnSidebar').innerHTML = icon('panel');
  $('#btnPalette').innerHTML = icon('command');
  const bellBtn = $('#btnBell');
  const n = computeNotifs().length;
  bellBtn.innerHTML = icon('bell') + `<span class="bell-badge" id="bellBadge" ${n ? '' : 'hidden'}>${n > 9 ? '9+' : n}</span>`;
  /* nav active */
  $$('#nav .nav-item').forEach(b => b.classList.toggle('active', b.dataset.view === RT.view));
  /* localized labels */
  localizeStatic();
  applySidebar();
}
function localizeStatic() {
  $$('[data-t]').forEach(el => { el.textContent = t(el.dataset.t); });
  $$('[data-t-ph]').forEach(el => { el.placeholder = t(el.dataset.tPh); });
  $$('[data-icon]').forEach(el => { if (!el.querySelector('svg')) el.innerHTML = icon(el.dataset.icon); });
}

/* bell dropdown */
function renderBellMenu(anchor) {
  $$('.ctxmenu').forEach(m => m.remove());
  const notifs = computeNotifs();
  const menu = document.createElement('div');
  menu.className = 'ctxmenu';
  menu.style.cssText = 'min-width:300px;max-width:min(90vw,360px);max-height:50vh;overflow-y:auto';
  menu.innerHTML = notifs.length
    ? notifs.map(n => `
      <div class="ctx-item ${n.level === 'bad' ? 'danger' : ''}" data-go="${n.go}">
        ${icon(n.level === 'bad' ? 'alert' : 'gauge', 14)}
        <span style="white-space:normal;line-height:1.6">${esc(n.msg)}</span>
      </div>`).join('')
    : `<div style="padding:16px;text-align:center;color:var(--text3);font-size:.8rem">${esc(t('notif.empty'))}</div>`;
  document.body.appendChild(menu);
  const r = anchor.getBoundingClientRect();
  const top = Math.min(r.bottom + 8, innerHeight - 12 - menu.offsetHeight);
  menu.style.top = top + 'px';
  menu.style[inland()] = Math.max(8, r[inland()] - 120) + 'px';
  menu.querySelectorAll('[data-go]').forEach(item => item.onclick = () => { closeMenus(); setView(item.dataset.go); });
  setTimeout(() => document.addEventListener('pointerdown', onDocMenu), 10);
}
function inland() { return document.documentElement.dir === 'rtl' ? 'right' : 'left'; }
function onDocMenu(e) { if (!e.target.closest('.ctxmenu')) { closeMenus(); } }
function closeMenus() {
  $$('.ctxmenu').forEach(m => m.remove());
  document.removeEventListener('pointerdown', onDocMenu);
}

/* add button menu */
function renderAddMenu(anchor) {
  $$('.ctxmenu').forEach(m => m.remove());
  const menu = document.createElement('div');
  menu.className = 'ctxmenu';
  const items = [
    { ic: 'layers', label: t('prov.new'), act: () => openProviderModal() },
    { ic: 'keys', label: t('keys.new'), act: () => openKeyModal() },
    { ic: 'zap', label: t('actions.testAll'), act: () => testAllProviders() },
    { ic: 'download', label: t('set.export'), act: () => exportBackup() },
  ];
  menu.innerHTML = items.map((it, i) => `<button class="ctx-item" data-i="${i}">${icon(it.ic,14)} ${esc(it.label)}</button>`).join('');
  document.body.appendChild(menu);
  const r = anchor.getBoundingClientRect();
  menu.style.top = (r.bottom + 8) + 'px';
  menu.style[inland()] = r[inland()] + 'px';
  menu.querySelectorAll('[data-i]').forEach(b => b.onclick = () => { closeMenus(); items[+b.dataset.i].act(); });
  setTimeout(() => document.addEventListener('pointerdown', onDocMenu), 10);
}

function applySidebar() {
  const rail = UI_PREFS.sidebar === 'rail';
  $('#appRoot').classList.toggle('rail', rail);
}
function toggleSidebar() {
  UI_PREFS.sidebar = UI_PREFS.sidebar === 'rail' ? 'full' : 'rail';
  savePrefs(); applySidebar();
}

/* ---------- views ---------- */
const VIEWS = ['dashboard','providers','models','combos','keys','logs','usage','docs','workersai','agents','settings'];
function setView(v) {
  if (!VIEWS.includes(v)) v = 'dashboard';
  RT.view = v;
  location.hash = '#/' + v;
  renderChrome();
  const main = $('#main');
  main.scrollTop = 0;
  const fn = {
    dashboard: renderDashboard, providers: renderProviders, models: renderModels, combos: renderCombos,
    keys: renderKeys, logs: renderLogs, usage: renderUsage, docs: renderDocs, workersai: renderWorkersAI, agents: renderAgents, settings: renderSettings,
  }[v];
  fn(main);
}
function viewHead(iconName, titleKey, subKey, extra) {
  return `<div class="view-head">
    <div><div class="view-title">${icon(iconName, 20)} ${esc(t(titleKey))}</div><div class="view-sub">${esc(t(subKey))}</div></div>
    ${extra || ''}
  </div>`;
}
function emptyState(iconName, title, sub, actionsHtml) {
  return `<div class="empty-state">
    <div class="es-art">${icon(iconName, 44)}</div>
    <h2>${esc(title)}</h2>
    <p>${esc(sub)}</p>
    <div class="es-acts">${actionsHtml || ''}</div>
  </div>`;
}

/* ============ charts (canvas, letterpress style) ============ */
function chartColors() {
  const st = getComputedStyle(document.documentElement);
  return {
    ink: st.getPropertyValue('--ink').trim(),
    faint: st.getPropertyValue('--ink-faint').trim(),
    accent: st.getPropertyValue('--accent').trim(),
    ok: st.getPropertyValue('--ok').trim(),
    bad: st.getPropertyValue('--bad').trim(),
    warn: st.getPropertyValue('--warn').trim(),
  };
}
function toEnDigits(s) { return String(s).replace(/[۰-۹]/g, d => '۰۱۲۳۴۵۶۷۸۹'.indexOf(d)).replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d)); }
function drawBars(canvas, labels, series, opts) {
  opts = opts || {};
  const dpr = Math.min(2, window.devicePixelRatio || 1);
  const w = canvas.clientWidth || 600, h = canvas.clientHeight || 200;
  canvas.width = w * dpr; canvas.height = h * dpr;
  const c = canvas.getContext('2d');
  c.scale(dpr, dpr);
  c.clearRect(0, 0, w, h);
  const col = chartColors();
  const padL = 38, padR = 8, padT = 10, padB = 22;
  const cw = w - padL - padR, chh = h - padT - padB;
  const maxVal = Math.max(1, ...series.flatMap(s => s.values));
  const steps = 4;
  /* grid */
  c.strokeStyle = col.ink; c.globalAlpha = .18; c.lineWidth = 1;
  c.setLineDash([3, 4]);
  for (let i = 0; i <= steps; i++) {
    const y = padT + chh - (chh * i / steps);
    c.beginPath(); c.moveTo(padL, y); c.lineTo(w - padR, y); c.stroke();
  }
  c.setLineDash([]);
  /* y labels (mono) */
  c.globalAlpha = .8; c.fillStyle = col.faint;
  c.font = '9px "JetBrains Mono",monospace';
  c.textAlign = 'left';
  for (let i = 0; i <= steps; i++) {
    const v = maxVal * i / steps;
    const y = padT + chh - (chh * i / steps);
    const label = v >= 1e6 ? (v / 1e6).toFixed(1).replace(/\.0$/, '') + 'M' : v >= 1e3 ? (v / 1e3).toFixed(1).replace(/\.0$/, '') + 'k' : toEnDigits(fmtNum(Math.round(v)));
    c.fillText(String(label), 2, y + 3);
  }
  /* x labels */
  const showEvery = Math.ceil(labels.length / Math.max(4, Math.floor(cw / 46)));
  c.textAlign = 'center';
  labels.forEach((lb, i) => {
    if (i % showEvery !== 0 && i !== labels.length - 1) return;
    const x = padL + cw * ((i + .5) / labels.length);
    c.fillText(toEnDigits(String(lb)), x, h - 6);
  });
  c.globalAlpha = 1;
  /* bars */
  const n = series.length;
  const slot = cw / Math.max(1, labels.length);
  const barW = Math.min(30, Math.max(2, (slot * .72) / n));
  labels.forEach((_, i) => {
    series.forEach((s, si) => {
      const v = s.values[i] || 0;
      if (!v) return;
      const bh = Math.max(1, chh * (v / maxVal));
      const x0 = padL + cw * ((i + .5) / labels.length) - (barW * n) / 2 + si * barW;
      const y0 = padT + chh - bh;
      c.fillStyle = s.color || col.accent;
      c.strokeStyle = col.ink; c.lineWidth = 1;
      c.beginPath();
      c.rect(x0 + .5, y0 + .5, barW - 1, bh - .5);
      c.fill(); c.globalAlpha = .55; c.stroke(); c.globalAlpha = 1;
    });
  });
  /* baseline */
  c.strokeStyle = col.ink; c.globalAlpha = .6; c.lineWidth = 1.5;
  c.beginPath(); c.moveTo(padL, padT + chh); c.lineTo(w - padR, padT + chh); c.stroke();
  c.globalAlpha = 1;
}

/* ============ dashboard ============ */
async function renderDashboard(main) {
  main.innerHTML = `<div class="view">${viewHead('dashboard', 'nav.dashboard', 'dash.sub')}${esc(t('common.loading'))}</div>`;
  let j;
  try { j = await api('/stats?days=' + RT.range); } catch { return; }
  STATE.stats = j;
  const s = j;
  const greet = t('dash.hello');
  const dateStr = new Intl.DateTimeFormat(LOCALE(), { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' }).format(new Date());
  const empty = s.counts.providers === 0;

  main.innerHTML = `
  <div class="view">
    ${viewHead('dashboard', 'nav.dashboard', 'dash.sub', `
      <div class="dash-range">
        ${[7,14,30].map(d => `<button class="${RT.range === d ? 'on' : ''}" data-range="${d}">${t('dash.days' + d)}</button>`).join('')}
      </div>`)}
    <div class="dash-hero">
      <div>
        <div class="dash-greet">${esc(greet)}</div>
        <div class="dash-date">${esc(dateStr)}</div>
      </div>
      <div style="margin-inline-start:auto" class="chipbar">
        <span class="badge ${s.counts.healthyChannels === s.counts.providers && s.counts.providers > 0 ? 'ok' : 'warn'}">
          ${icon('shield', 11)} ${esc(t('dash.channelHealth', { ok: s.counts.healthyChannels, total: s.counts.providers }))}
        </span>
      </div>
    </div>

    ${empty ? emptyState('layers', t('dash.empty.title'), t('dash.empty.sub'),
      `<button class="btn primary" id="dashEmptyAdd">${icon('plus',15)} ${esc(t('dash.empty.start'))}</button>`) : ''}

    <div class="stat-grid">
      <div class="stat-card"><div class="sc-ic">${icon('zap',16)}</div><div class="sc-val">${fmtNum(s.today.requests)}</div><div class="sc-label">${esc(t('dash.today'))}</div></div>
      <div class="stat-card"><div class="sc-ic">${icon('model',16)}</div><div class="sc-val">${fmtNum(s.today.tokens)}</div><div class="sc-label">${esc(t('dash.todayTokens'))}</div></div>
      <div class="stat-card"><div class="sc-ic">${icon('wallet',16)}</div><div class="sc-val">$${fmtCost(s.today.cost)}</div><div class="sc-label">${esc(t('dash.todayCost'))}</div></div>
      <div class="stat-card"><div class="sc-ic">${icon('gauge',16)}</div><div class="sc-val">${fmtNum(s.totals.avgLatency)}<small style="font-size:.6em">ms</small></div><div class="sc-label">${esc(t('dash.avgLatency'))}</div></div>
      <div class="stat-card"><div class="sc-ic">${icon('activity',16)}</div><div class="sc-val">${fmtNum(s.totals.requests)}</div><div class="sc-label">${esc(t('dash.requests'))}</div></div>
      <div class="stat-card"><div class="sc-ic">${icon('keys',16)}</div><div class="sc-val">${fmtNum(s.counts.activeKeys)}</div><div class="sc-label">${esc(t('nav.keys'))}</div></div>
    </div>

    <div class="dash-grid">
      <div class="dash-col">
        <div class="panel">
          <div class="panel-head">${icon('chart',16)} ${esc(t('dash.byDay'))}
            <div class="seg" style="margin-inline-start:auto" id="dashMetric">
              <button data-m="requests" class="on">${esc(t('common.requests'))}</button>
              <button data-m="tokens">${esc(t('common.tokens'))}</button>
              <button data-m="cost">${esc(t('common.cost'))}</button>
            </div>
          </div>
          <div class="panel-body" style="padding-bottom:8px">
            <div class="chart-frame"><canvas id="dashChart"></canvas></div>
            <div class="chart-legend">
              <span class="cl"><span class="ss-dot" style="background:var(--accent)"></span><span id="dashLegend1"></span></span>
              <span class="cl"><span class="ss-dot" style="background:var(--bad)"></span>${esc(t('dash.errors'))}</span>
            </div>
          </div>
        </div>
        <div class="panel">
          <div class="panel-head">${icon('list',16)} ${esc(t('dash.recent'))}
            <button class="btn sm" id="dashAllLogs" style="margin-inline-start:auto">${icon('external',13)} ${esc(t('nav.logs'))}</button>
          </div>
          <div class="panel-body" style="padding:0">
            ${recentLogsTable(s.recent)}
          </div>
        </div>
      </div>
      <div class="dash-col">
        <div class="panel">
          <div class="panel-head">${icon('sparkle',16)} ${esc(t('dash.quick'))}</div>
          <div class="quick-grid" style="padding:14px 16px">
            <button class="quick-btn" data-quick="prov">${icon('layers',21)}${esc(t('dash.q.addProvider'))}</button>
            <button class="quick-btn" data-quick="key">${icon('keys',21)}${esc(t('dash.q.addKey'))}</button>
            <button class="quick-btn" data-quick="test">${icon('zap',21)}${esc(t('dash.q.testAll'))}</button>
            <button class="quick-btn" data-quick="backup">${icon('download',21)}${esc(t('dash.q.export'))}</button>
          </div>
        </div>
        <div class="panel">
          <div class="panel-head">${icon('model',16)} ${esc(t('dash.byModel'))}</div>
          <div class="panel-body" style="padding:0">${topTable(s.byModel, x => x.model, x => fmtNum(x.requests), x => '$' + fmtCost(x.cost))}</div>
        </div>
        <div class="panel">
          <div class="panel-head">${icon('layers',16)} ${esc(t('dash.byProvider'))}</div>
          <div class="panel-body" style="padding:0">${topTable(s.byProvider, x => x.name, x => fmtNum(x.requests), x => '$' + fmtCost(x.cost))}</div>
        </div>
        <div class="panel">
          <div class="panel-head">${icon('keys',16)} ${esc(t('dash.byKey'))}</div>
          <div class="panel-body" style="padding:0">${topTable(s.byKey, x => x.name, x => fmtNum(x.requests), x => '$' + fmtCost(x.cost))}</div>
        </div>
      </div>
    </div>
  </div>`;

  /* interactions */
  main.querySelectorAll('[data-range]').forEach(b => b.onclick = () => { RT.range = +b.dataset.range; renderDashboard(main); });
  const dq = main.querySelector('#dashEmptyAdd'); if (dq) dq.onclick = () => openProviderModal();
  main.querySelector('#dashAllLogs').onclick = () => setView('logs');
  main.querySelectorAll('[data-quick]').forEach(b => b.onclick = () => {
    const q = b.dataset.quick;
    if (q === 'prov') openProviderModal();
    else if (q === 'key') openKeyModal();
    else if (q === 'test') testAllProviders();
    else if (q === 'backup') exportBackup();
  });
  let metric = 'requests';
  const drawDash = () => {
    const byDay = s.byDay || [];
    const labels = byDay.map(d => dayLabel(d.day));
    const vals = byDay.map(d => metric === 'requests' ? d.requests : metric === 'tokens' ? (d.tin + d.tout) : d.cost);
    const errs = byDay.map(d => d.errors || 0);
    const legend1 = main.querySelector('#dashLegend1');
    if (legend1) legend1.textContent = t(metric === 'requests' ? 'common.requests' : metric === 'tokens' ? 'common.tokens' : 'common.cost');
    const cv = main.querySelector('#dashChart');
    const cc = chartColors();
    if (cv) drawBars(cv, labels, [
      { values: vals, color: cc.accent },
      ...(errs.some(e => e > 0) && metric === 'requests' ? [{ values: errs, color: cc.bad }] : []),
    ]);
  };
  main.querySelectorAll('#dashMetric button').forEach(b => b.onclick = () => {
    main.querySelectorAll('#dashMetric button').forEach(x => x.classList.remove('on'));
    b.classList.add('on'); metric = b.dataset.m; drawDash();
  });
  drawDash();
}

function recentLogsTable(rows) {
  if (!rows || !rows.length) return `<div style="padding:18px;color:var(--text3);text-align:center;font-size:.82rem">${esc(t('logs.empty'))}</div>`;
  return `<div class="table-wrap"><table class="tbl">
    <thead><tr><th>${esc(t('common.time'))}</th><th>${esc(t('common.key'))}</th><th>${esc(t('common.model'))}</th><th>${esc(t('logs.in'))}/${esc(t('logs.out'))}</th><th>${esc(t('common.cost'))}</th><th>${esc(t('common.status'))}</th></tr></thead>
    <tbody>${rows.map(r => `<tr>
      <td class="td-mono">${esc(fmtDateTime(r.ts))}</td>
      <td class="td-strong">${esc(r.key_name || '—')}</td>
      <td class="td-mono">${esc(r.model)}${smartBadge(r.smart_route)}</td>
      <td class="num">${fmtNum(r.input_tokens)} / ${fmtNum(r.output_tokens)}</td>
      <td class="num">$${fmtCost(r.cost)}</td>
      <td>${r.ok ? `<span class="badge ok">${r.status_code || 200}</span>` : `<span class="badge bad">${r.status_code || 'ERR'}</span>`}</td>
    </tr>`).join('')}</tbody>
  </table></div>`;
}
function topTable(rows, nameFn, valFn, rightFn) {
  if (!rows || !rows.length) return `<div style="padding:16px;color:var(--text3);text-align:center;font-size:.8rem">${esc(t('usage.noData'))}</div>`;
  const max = Math.max(...rows.map(r => valFn(r).replace(/[^\d]/g, '') || 0), 1);
  return `<div style="padding:6px 16px 14px">${rows.slice(0, 8).map(r => `
    <div class="act-row" style="display:flex;align-items:center;gap:10px;padding:8px 0;border-bottom:1px dotted var(--ink);font-size:.8rem">
      <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" class="td-strong">${esc(String(nameFn(r)))}</span>
      <div class="usage-bar ok" style="flex:1;min-width:40px"><i style="width:${Math.max(4, Math.round((parseInt(valFn(r).replace(/[^\d]/g,''))||0)/max*100))}%"></i></div>
      <span class="num" style="font-size:.72rem">${esc(valFn(r))}</span>
      <span class="num" style="font-size:.7rem;color:var(--text3)">${esc(rightFn(r))}</span>
    </div>`).join('')}</div>`;
}

/* ---------- continue in admin2.js (same scope) ---------- */
