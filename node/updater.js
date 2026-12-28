/* =====================================================================
   API Router — self-updater for the Node self-host edition
   ---------------------------------------------------------------------
   Checks GitHub for a newer version/commit, downloads the repo tarball
   (zero dependencies: zlib + a tiny tar reader), replaces the app files
   in place while preserving data/, and restarts the process.

   Env:
     UPDATE_CHECK=0            disable update checks entirely
     UPDATE_AUTO=0             check only (never auto-apply / auto-restart)
     UPDATE_INTERVAL_HOURS=6   periodic check interval
     UPDATE_INTERVAL_MINUTES   same, in minutes (takes precedence; for tests)
     UPDATE_BOOT_DELAY_MS=1500 delay before the boot check
     UPDATE_REPO=owner/repo    default Mohammad-amin-sabouhi/API-Router
     UPDATE_BRANCH=main        default main
     UPDATE_RESTART=0          apply files but do not restart the process
     UPDATE_API_BASE           override https://api.github.com
     UPDATE_RAW_BASE           override https://raw.githubusercontent.com
     UPDATE_CODELOAD_BASE      override https://codeload.github.com
   ===================================================================== */
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');

const DEFAULT_REPO = 'Mohammad-amin-sabouhi/API-Router';
const DEFAULT_BRANCH = 'main';
const MAX_ARCHIVE_BYTES = 40 * 1024 * 1024;

function parseSemver(v) {
  const m = String(v || '').match(/(\d+)\.(\d+)\.(\d+)/);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : [0, 0, 0];
}
function cmpSemver(a, b) {
  const x = parseSemver(a), y = parseSemver(b);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i];
  return 0;
}

/* ---------- minimal tar reader (ustar + GNU longname + pax path) ---------- */
function readCString(buf, start, len) {
  let end = start;
  const max = Math.min(buf.length, start + len);
  while (end < max && buf[end] !== 0) end++;
  return buf.toString('utf8', start, end);
}
function parseTar(buf) {
  const entries = [];
  let off = 0;
  let longName = null;
  while (off + 512 <= buf.length) {
    const hdr = buf.subarray(off, off + 512);
    let allZero = true;
    for (let i = 0; i < 512; i++) if (hdr[i] !== 0) { allZero = false; break; }
    if (allZero) break;
    let name = readCString(hdr, 0, 100);
    const prefix = readCString(hdr, 345, 155);
    if (prefix) name = prefix + '/' + name;
    const size = parseInt(readCString(hdr, 124, 12).trim() || '0', 8) || 0;
    const type = String.fromCharCode(hdr[156] || 48);
    const dataStart = off + 512;
    const data = buf.subarray(dataStart, Math.min(buf.length, dataStart + size));
    if (type === 'L') {
      longName = data.toString('utf8').replace(/\0+$/, '');
    } else if (type === 'x' || type === 'g') {
      const pax = data.toString('utf8');
      const m = pax.match(/\d+ path=([^\n]+)\n/);
      if (m) longName = m[1];
    } else {
      if (longName) { name = longName; longName = null; }
      if (type === '0' || type === '\0' || type === '7') entries.push({ name, data });
    }
    off = dataStart + Math.ceil(size / 512) * 512;
  }
  return entries;
}

function extractNodeFiles(tarBuf, destDir) {
  const entries = parseTar(tarBuf);
  let root = '';
  for (const e of entries) {
    const i = e.name.indexOf('/');
    if (i > 0) { root = e.name.slice(0, i + 1); break; }
  }
  const files = [];
  for (const e of entries) {
    let rel = e.name;
    if (root && rel.startsWith(root)) rel = rel.slice(root.length);
    if (!rel.startsWith('node/')) continue;
    const sub = rel.slice('node/'.length);
    if (!sub || sub.endsWith('/')) continue;
    if (sub === 'data' || sub.startsWith('data/')) continue;
    if (sub.includes('..') || sub.startsWith('/') || sub.startsWith('\\') || /^[A-Za-z]:/.test(sub)) continue;
    const target = path.join(destDir, sub);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, e.data);
    files.push(sub);
  }
  return files;
}

function createUpdater(opts) {
  const appDir = opts.appDir;
  const dataDir = opts.dataDir;
  const env = opts.env || process.env;
  const log = typeof opts.log === 'function' ? opts.log : () => { };
  const fetchImpl = opts.fetchImpl || null;
  const canRestartFn = typeof opts.canRestart === 'function' ? opts.canRestart : () => true;
  const restartFn = typeof opts.restart === 'function' ? opts.restart : null;

  const repo = String(env.UPDATE_REPO || DEFAULT_REPO).trim();
  const branch = String(env.UPDATE_BRANCH || DEFAULT_BRANCH).trim();
  const apiBase = String(env.UPDATE_API_BASE || 'https://api.github.com').replace(/\/+$/, '');
  const rawBase = String(env.UPDATE_RAW_BASE || 'https://raw.githubusercontent.com').replace(/\/+$/, '');
  const codeloadBase = String(env.UPDATE_CODELOAD_BASE || 'https://codeload.github.com').replace(/\/+$/, '');
  const disabled = String(env.UPDATE_CHECK || '') === '0';
  const autoAllowed = String(env.UPDATE_AUTO || '') !== '0';
  const restartAllowed = String(env.UPDATE_RESTART || '') !== '0';
  const intervalMinutes = Number(env.UPDATE_INTERVAL_MINUTES || 0);
  const intervalHours = Number(env.UPDATE_INTERVAL_HOURS || 6) || 6;
  const intervalMs = intervalMinutes > 0 ? intervalMinutes * 60 * 1000 : intervalHours * 60 * 60 * 1000;
  const bootDelayMs = Math.max(0, Number(env.UPDATE_BOOT_DELAY_MS || 1500) || 0);

  const configFile = path.join(dataDir, 'update.json');
  const state = {
    autoUpdate: true,
    lastCheck: null,
    latest: null,
    lastError: '',
    available: false,
    applying: false,
    pendingRestart: false,
    updatedAt: null,
    restarting: false,
  };
  let bootTimer = null;
  let intervalTimer = null;

  function readLocal() {
    let version = '';
    let commit = '';
    try {
      const pkg = JSON.parse(fs.readFileSync(path.join(appDir, 'package.json'), 'utf8'));
      version = String(pkg.version || '');
    } catch { }
    try {
      const v = JSON.parse(fs.readFileSync(path.join(appDir, '.version.json'), 'utf8').replace(/^\uFEFF/, ''));
      if (!version && v.version) version = String(v.version);
      if (v.commit) commit = String(v.commit);
    } catch { }
    if (!version) {
      try {
        const head = fs.readFileSync(path.join(appDir, 'core.js'), 'utf8');
        const m = head.match(/APP_VERSION\s*=\s*['"]([^'"]+)['"]/);
        if (m) version = m[1];
      } catch { }
    }
    return { version: version || '0.0.0', commit };
  }

  function loadConfig() {
    try {
      const c = JSON.parse(fs.readFileSync(configFile, 'utf8').replace(/^\uFEFF/, ''));
      if (c && typeof c === 'object') {
        if (typeof c.autoUpdate === 'boolean') state.autoUpdate = c.autoUpdate;
        if (c.lastCheck) state.lastCheck = c.lastCheck;
        if (c.latest && typeof c.latest === 'object') state.latest = c.latest;
      }
    } catch { }
  }
  function saveConfig() {
    try {
      fs.mkdirSync(dataDir, { recursive: true });
      fs.writeFileSync(configFile, JSON.stringify({
        autoUpdate: state.autoUpdate,
        lastCheck: state.lastCheck,
        latest: state.latest,
      }, null, 2));
    } catch { }
  }

  async function doFetch(url, init) {
    const timeout = (init && init.timeoutMs) || 15000;
    const reqInit = { ...(init || {}), signal: AbortSignal.timeout(timeout) };
    delete reqInit.timeoutMs;
    const headers = { 'User-Agent': 'api-router-updater', ...(reqInit.headers || {}) };
    reqInit.headers = headers;
    if (fetchImpl) {
      try { return await fetchImpl(url, reqInit); } catch (e) {
        try { return await fetch(url, reqInit); } catch { throw e; }
      }
    }
    return fetch(url, reqInit);
  }

  async function checkRemote() {
    let sha = '';
    let date = '';
    let commitErr = null;
    try {
      const res = await doFetch(`${apiBase}/repos/${repo}/commits/${encodeURIComponent(branch)}`, {
        headers: { Accept: 'application/vnd.github+json' }, timeoutMs: 12000,
      });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const c = await res.json();
      sha = String(c.sha || '');
      date = (c.commit && c.commit.committer && c.commit.committer.date) || '';
    } catch (e) { commitErr = e; }
    let remoteVersion = '';
    const ref = sha || branch;
    try {
      const res = await doFetch(`${rawBase}/${repo}/${ref}/node/package.json`, { timeoutMs: 12000 });
      if (res.ok) {
        const pkg = await res.json();
        remoteVersion = String(pkg.version || '');
      }
    } catch { }
    if (!remoteVersion) {
      try {
        const res = await doFetch(`${rawBase}/${repo}/${ref}/src/00_head.js`, { timeoutMs: 12000 });
        if (res.ok) {
          const t = await res.text();
          const m = t.match(/APP_VERSION\s*=\s*['"]([^'"]+)['"]/);
          if (m) remoteVersion = m[1];
        }
      } catch { }
    }
    if (!remoteVersion && !sha) throw new Error('update check failed' + (commitErr ? ': ' + commitErr.message : ''));
    return { version: remoteVersion, commit: sha, date };
  }

  function status() {
    const current = readLocal();
    return {
      supported: true,
      enabled: !disabled,
      autoUpdate: state.autoUpdate,
      autoAllowed,
      current,
      latest: state.latest,
      available: !!state.available,
      lastCheck: state.lastCheck,
      lastError: state.lastError,
      applying: state.applying,
      pendingRestart: state.pendingRestart,
      updatedAt: state.updatedAt,
      restarting: state.restarting,
      repo,
      branch,
      intervalHours,
    };
  }

  async function check() {
    if (disabled) return status();
    state.lastError = '';
    try {
      const remote = await checkRemote();
      const local = readLocal();
      let available = false;
      if (remote.version) {
        const cmp = cmpSemver(remote.version, local.version);
        if (cmp > 0) available = true;
        else if (cmp === 0 && local.commit && remote.commit && local.commit !== remote.commit) available = true;
      } else if (remote.commit && local.commit && remote.commit !== local.commit) {
        available = true;
      }
      state.latest = remote;
      state.available = available;
      state.lastCheck = new Date().toISOString();
      saveConfig();
      return status();
    } catch (e) {
      state.lastError = String((e && e.message) || e);
      state.lastCheck = new Date().toISOString();
      saveConfig();
      return status();
    }
  }

  async function downloadTarball() {
    const sha = state.latest && state.latest.commit;
    const urls = sha
      ? [`${codeloadBase}/${repo}/tar.gz/${sha}`, `${codeloadBase}/${repo}/tar.gz/refs/heads/${encodeURIComponent(branch)}`]
      : [`${codeloadBase}/${repo}/tar.gz/refs/heads/${encodeURIComponent(branch)}`];
    let res = null;
    let lastErr = null;
    for (const url of urls) {
      try {
        const r = await doFetch(url, { timeoutMs: 60000, redirect: 'follow' });
        if (r.ok) { res = r; break; }
        lastErr = new Error('download failed: HTTP ' + r.status);
      } catch (e) { lastErr = e; }
    }
    if (!res) throw lastErr || new Error('download failed');
    const len = Number(res.headers.get('content-length') || 0);
    if (len > MAX_ARCHIVE_BYTES) throw new Error('archive too large');
    const ab = await res.arrayBuffer();
    if (ab.byteLength > MAX_ARCHIVE_BYTES) throw new Error('archive too large');
    return zlib.gunzipSync(Buffer.from(ab));
  }

  async function apply() {
    if (disabled) return { ...status(), updated: false };
    if (state.applying) return { ...status(), updated: false };
    state.applying = true;
    state.lastError = '';
    let updated = false;
    try {
      if (!state.latest || !state.available) await check();
      if (!state.available || !state.latest) return { ...status(), updated: false };
      const info = state.latest;
      const tarBuf = await downloadTarball();
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'api-router-upd-'));
      try {
        const files = extractNodeFiles(tarBuf, tmp);
        if (!files.includes('server.js') || !files.includes('core.js')) throw new Error('archive is missing server files');
        for (const f of files) {
          const src = path.join(tmp, f);
          const dst = path.join(appDir, f);
          fs.mkdirSync(path.dirname(dst), { recursive: true });
          fs.copyFileSync(src, dst);
        }
        const newVersion = readLocal().version || info.version || '';
        if (state.latest) state.latest = { ...state.latest, version: newVersion };
        fs.writeFileSync(path.join(appDir, '.version.json'), JSON.stringify({
          version: newVersion,
          commit: info.commit || '',
          updatedAt: new Date().toISOString(),
        }, null, 2));
        updated = true;
        state.available = false;
        state.pendingRestart = true;
        state.updatedAt = new Date().toISOString();
        log(`updated to v${newVersion || '?'}${info.commit ? ' (' + info.commit.slice(0, 7) + ')' : ''}`);
      } finally {
        try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { }
      }
      return { ...status(), updated };
    } catch (e) {
      state.lastError = String((e && e.message) || e);
      saveConfig();
      throw e;
    } finally {
      state.applying = false;
    }
  }

  function restart() {
    if (state.restarting) return false;
    if (!restartAllowed) { state.pendingRestart = true; return false; }
    state.restarting = true;
    try {
      if (restartFn) {
        const ok = restartFn();
        if (ok === false) { state.restarting = false; state.pendingRestart = true; return false; }
        return true;
      }
    } catch (e) {
      state.restarting = false;
      state.lastError = 'restart failed: ' + String((e && e.message) || e);
      return false;
    }
    state.restarting = false;
    return false;
  }

  function onIdle() {
    if (state.pendingRestart && !state.applying && !state.restarting) {
      if (canRestartFn()) restart();
    }
  }

  async function checkAndUpdate() {
    if (disabled) return status();
    const st = await check();
    if (st.available && state.autoUpdate && autoAllowed) {
      const res = await apply();
      if (res.updated && canRestartFn()) restart();
      return { ...status(), updated: !!res.updated };
    }
    return { ...status(), updated: false };
  }

  function configure(patch) {
    if (patch && typeof patch.autoUpdate === 'boolean') state.autoUpdate = patch.autoUpdate;
    saveConfig();
    return status();
  }

  function autoStart() {
    if (disabled) return;
    loadConfig();
    if (!autoAllowed) return;
    const run = () => {
      checkAndUpdate().catch((e) => { log('update check failed: ' + String((e && e.message) || e)); });
    };
    bootTimer = setTimeout(run, bootDelayMs);
    intervalTimer = setInterval(run, intervalMs);
    if (bootTimer.unref) bootTimer.unref();
    if (intervalTimer.unref) intervalTimer.unref();
  }

  function stop() {
    if (bootTimer) { clearTimeout(bootTimer); bootTimer = null; }
    if (intervalTimer) { clearInterval(intervalTimer); intervalTimer = null; }
  }

  loadConfig();
  return {
    status, check, apply, configure, restart, onIdle, autoStart, stop, checkAndUpdate,
    canRestart: canRestartFn,
    get autoUpdate() { return state.autoUpdate; },
    set autoUpdate(v) { state.autoUpdate = !!v; saveConfig(); },
  };
}

module.exports = { createUpdater, parseTar, extractNodeFiles, cmpSemver, parseSemver };
