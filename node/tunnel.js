/* =====================================================================
   Cloudflare Tunnel manager for the Node self-host edition
   ---------------------------------------------------------------------
   Turns the local router into a public HTTPS endpoint through Cloudflare:
     - quick tunnel:  cloudflared tunnel --url http://127.0.0.1:PORT
                      (no Cloudflare account needed, random *.trycloudflare.com)
     - named tunnel:  cloudflared tunnel run --token <TUNNEL_TOKEN>
                      (stable custom hostname from the Cloudflare dashboard)
   The cloudflared binary is auto-detected (PATH / data/bin) and can be
   downloaded on demand. The process auto-restarts with backoff.
   ===================================================================== */
'use strict';
const fs = require('fs');
const path = require('path');
const os = require('os');
const https = require('https');
const http = require('http');
const { spawn, spawnSync } = require('child_process');

const ANSI_RE = /\x1b\[[0-9;?]*[ -/]*[@-~]/g;

function stripAnsi(s) { return String(s || '').replace(ANSI_RE, ''); }

function findInPath(name) {
  const isWin = process.platform === 'win32';
  const exts = isWin ? (process.env.PATHEXT || '.EXE;.CMD;.BAT').split(';') : [''];
  const dirs = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const dir of dirs) {
    for (const ext of exts) {
      const p = path.join(dir, name + ext);
      try { if (fs.existsSync(p) && fs.statSync(p).isFile()) return p; } catch { }
    }
  }
  return null;
}

function assetForPlatform() {
  const plat = process.platform, arch = process.arch;
  if (plat === 'win32') return { asset: 'cloudflared-windows-amd64.exe', archive: false, bin: 'cloudflared.exe' };
  if (plat === 'linux') {
    if (arch === 'arm64') return { asset: 'cloudflared-linux-arm64', archive: false, bin: 'cloudflared' };
    if (arch === 'arm') return { asset: 'cloudflared-linux-arm', archive: false, bin: 'cloudflared' };
    return { asset: 'cloudflared-linux-amd64', archive: false, bin: 'cloudflared' };
  }
  if (plat === 'darwin') {
    if (arch === 'arm64') return { asset: 'cloudflared-darwin-arm64.tgz', archive: true, bin: 'cloudflared' };
    return { asset: 'cloudflared-darwin-amd64.tgz', archive: true, bin: 'cloudflared' };
  }
  return null;
}

function download(url, dest, redirects) {
  return new Promise((resolve, reject) => {
    const mod = url.startsWith('https:') ? https : http;
    const req = mod.get(url, { headers: { 'User-Agent': 'api-router-tunnel' } }, (res) => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && (redirects || 0) < 6) {
        res.resume();
        const next = new URL(res.headers.location, url).toString();
        return download(next, dest, (redirects || 0) + 1).then(resolve, reject);
      }
      if (res.statusCode !== 200) { res.resume(); return reject(new Error('download failed: HTTP ' + res.statusCode)); }
      const tmp = dest + '.part';
      const out = fs.createWriteStream(tmp);
      res.pipe(out);
      out.on('finish', () => out.close(() => {
        try {
          try { fs.rmSync(dest, { force: true }); } catch { }
          fs.renameSync(tmp, dest);
          resolve(dest);
        } catch (e) { reject(e); }
      }));
      out.on('error', reject);
    });
    req.on('error', reject);
    req.setTimeout(180000, () => req.destroy(new Error('download timeout')));
  });
}

function splitArgs(str) {
  const out = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(String(str || '')))) out.push(m[1] !== undefined ? m[1] : (m[2] !== undefined ? m[2] : m[3]));
  return out;
}

function createTunnelManager(opts) {
  const port = opts.port;
  const host = opts.host || '127.0.0.1';
  const dataDir = opts.dataDir;
  const env = opts.env || process.env;
  const log = opts.log || (() => { });
  const configFile = path.join(dataDir, 'tunnel.json');
  const binDir = path.join(dataDir, 'bin');
  const localHost = (!host || host === '0.0.0.0' || host === '::') ? '127.0.0.1' : host;
  const localUrl = `http://${localHost}:${port}`;

  let child = null;
  let desired = false;
  let stopping = false;
  let restartTimer = null;
  let restartDelay = 1000;
  let restarts = 0;
  let lastError = '';
  let publicUrl = '';
  let startedAt = null;
  let logTail = [];
  let installedPath = null;

  function loadConfig() {
    const def = { enabled: false, mode: 'quick', token: '', url: '', autoDownload: true, customArgs: '' };
    try {
      const j = JSON.parse(fs.readFileSync(configFile, 'utf8'));
      return { ...def, ...(j || {}) };
    } catch { return def; }
  }
  function saveConfig(cfg) {
    try {
      fs.mkdirSync(dataDir, { recursive: true });
      fs.writeFileSync(configFile, JSON.stringify(cfg, null, 2));
    } catch { /* best effort */ }
  }
  function mergeConfig(patch) {
    const cur = loadConfig();
    const next = { ...cur };
    if (patch.mode !== undefined) next.mode = patch.mode === 'token' ? 'token' : 'quick';
    if (patch.token !== undefined) next.token = String(patch.token || '').trim();
    if (patch.url !== undefined) next.url = String(patch.url || '').trim();
    if (patch.autoDownload !== undefined) next.autoDownload = !!patch.autoDownload;
    if (patch.customArgs !== undefined) next.customArgs = String(patch.customArgs || '').slice(0, 500);
    if (patch.enabled !== undefined) next.enabled = !!patch.enabled;
    saveConfig(next);
    return next;
  }
  function binaryInfo() {
    if (env.CLOUDFLARED_BIN && fs.existsSync(env.CLOUDFLARED_BIN)) return { found: true, path: env.CLOUDFLARED_BIN, source: 'env' };
    const plat = assetForPlatform();
    const local = path.join(binDir, plat ? plat.bin : (process.platform === 'win32' ? 'cloudflared.exe' : 'cloudflared'));
    if (fs.existsSync(local)) return { found: true, path: local, source: 'data/bin' };
    if (installedPath && fs.existsSync(installedPath)) return { found: true, path: installedPath, source: 'data/bin' };
    const inPath = findInPath('cloudflared');
    if (inPath) return { found: true, path: inPath, source: 'PATH' };
    return { found: false, path: null, source: null };
  }
  async function install() {
    const plat = assetForPlatform();
    if (!plat) throw new Error('cloudflared auto-download is not supported on ' + process.platform + '/' + process.arch + ' — install cloudflared manually');
    fs.mkdirSync(binDir, { recursive: true });
    const dest = path.join(binDir, plat.bin);
    if (fs.existsSync(dest)) { installedPath = dest; return { ok: true, path: dest, already: true }; }
    const url = 'https://github.com/cloudflare/cloudflared/releases/latest/download/' + plat.asset;
    log('tunnel: downloading ' + plat.asset + ' …');
    if (plat.archive) {
      const tgz = path.join(binDir, plat.asset);
      await download(url, tgz);
      const r = spawnSync('tar', ['-xzf', tgz, '-C', binDir], { stdio: 'ignore' });
      try { fs.rmSync(tgz, { force: true }); } catch { }
      if (r.status !== 0 || !fs.existsSync(dest)) throw new Error('failed to extract cloudflared archive');
    } else {
      await download(url, dest);
    }
    try { fs.chmodSync(dest, 0o755); } catch { }
    installedPath = dest;
    log('tunnel: cloudflared installed at ' + dest);
    return { ok: true, path: dest };
  }
  function pushLog(line) {
    const clean = stripAnsi(line).trim();
    if (!clean) return;
    logTail.push(clean.slice(0, 300));
    if (logTail.length > 25) logTail.shift();
    const m = clean.match(/https:\/\/[a-z0-9-]+\.trycloudflare\.com/i);
    if (m) publicUrl = m[0];
  }
  function buildArgs(cfg) {
    const args = [];
    const extra = cfg.customArgs ? splitArgs(cfg.customArgs) : [];
    const hasProtocol = extra.some(a => a === '--protocol' || a.startsWith('--protocol='));
    if (cfg.mode === 'token') {
      const token = cfg.token || env.TUNNEL_TOKEN || '';
      if (!token) throw new Error('tunnel token is required for named-tunnel mode');
      args.push('tunnel', '--no-autoupdate', 'run', '--token', token);
    } else {
      args.push('tunnel', '--no-autoupdate', '--url', localUrl);
    }
    /* HTTP/2 over TCP 443 works on networks that block QUIC/UDP 7844 */
    if (!hasProtocol) args.push('--protocol', 'http2');
    args.push(...extra);
    return args;
  }
  function scheduleRestart() {
    if (!desired || stopping) return;
    const delay = Math.min(30000, restartDelay);
    restartDelay = Math.min(30000, restartDelay * 2);
    restarts++;
    log(`tunnel: restarting in ${Math.round(delay / 1000)}s (attempt ${restarts})`);
    restartTimer = setTimeout(() => { restartTimer = null; if (desired && !stopping) launch(); }, delay);
  }
  function launch() {
    const cfg = loadConfig();
    let bin;
    try { bin = binaryInfo(); } catch { bin = { found: false }; }
    if (!bin.found) {
      lastError = 'cloudflared binary not found';
      return false;
    }
    let args;
    try { args = buildArgs(cfg); } catch (e) { lastError = String(e.message || e); return false; }
    publicUrl = cfg.mode === 'token' ? (cfg.url || '') : '';
    lastError = '';
    startedAt = new Date().toISOString();
    try {
      const useShell = process.platform === 'win32' && /\.(cmd|bat)$/i.test(bin.path);
      child = spawn(bin.path, args, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, env: { ...process.env, ...env }, shell: useShell });
    } catch (e) {
      lastError = String(e.message || e);
      child = null;
      scheduleRestart();
      return false;
    }
    const onData = (d) => { for (const line of String(d).split(/\r?\n/)) pushLog(line); };
    if (child.stdout) child.stdout.on('data', onData);
    if (child.stderr) child.stderr.on('data', onData);
    child.on('error', (e) => { lastError = String(e.message || e); });
    child.on('exit', (code, signal) => {
      child = null;
      if (!stopping && desired) {
        lastError = lastError || `cloudflared exited (code ${code}${signal ? ', ' + signal : ''})`;
        scheduleRestart();
      }
    });
    log('tunnel: started cloudflared (' + cfg.mode + ' mode) → ' + localUrl);
    return true;
  }
  async function start(patch) {
    if (patch && Object.keys(patch).length) mergeConfig({ ...patch, enabled: true });
    else mergeConfig({ enabled: true });
    desired = true;
    stopping = false;
    restartDelay = 1000;
    if (child) return status();
    let bin = binaryInfo();
    if (!bin.found) {
      const cfg = loadConfig();
      if (cfg.autoDownload !== false) {
        try { await install(); bin = binaryInfo(); }
        catch (e) { lastError = String(e.message || e); return status(); }
      }
    }
    if (!bin.found) {
      lastError = 'cloudflared binary not found — install it (Cloudflare docs) or let the panel download it';
      return status();
    }
    launch();
    return status();
  }
  async function stop() {
    desired = false;
    stopping = true;
    if (restartTimer) { clearTimeout(restartTimer); restartTimer = null; }
    const c = child;
    child = null;
    if (c) {
      await new Promise((resolve) => {
        let done = false;
        const finish = () => { if (!done) { done = true; resolve(); } };
        c.once('exit', finish);
        try { c.kill('SIGTERM'); } catch { finish(); }
        setTimeout(() => { try { c.kill('SIGKILL'); } catch { } finish(); }, 2500);
      });
    }
    stopping = false;
    publicUrl = '';
    startedAt = null;
    mergeConfig({ enabled: false });
    return status();
  }
  async function restart(patch) {
    await stop();
    return start(patch);
  }
  function configure(patch) {
    const cfg = mergeConfig(patch || {});
    return { ...status(), config: publicConfig(cfg) };
  }
  function publicConfig(cfg) {
    return { enabled: !!cfg.enabled, mode: cfg.mode, tokenSet: !!(cfg.token || env.TUNNEL_TOKEN), url: cfg.url || '', autoDownload: cfg.autoDownload !== false, customArgs: cfg.customArgs || '' };
  }
  function status() {
    const cfg = loadConfig();
    const bin = binaryInfo();
    return {
      running: !!child,
      pid: child ? child.pid : null,
      url: publicUrl || (cfg.mode === 'token' ? cfg.url : '') || '',
      localUrl,
      mode: cfg.mode,
      startedAt: child ? startedAt : null,
      restarts,
      lastError,
      binary: bin,
      config: publicConfig(cfg),
      logTail: logTail.slice(-12),
    };
  }
  async function autoStart() {
    const cfg = loadConfig();
    const want = cfg.enabled || env.TUNNEL === '1' || env.TUNNEL === 'true' || !!env.TUNNEL_TOKEN;
    if (!want) return;
    if (env.TUNNEL_TOKEN && !cfg.token) mergeConfig({ token: env.TUNNEL_TOKEN, mode: 'token' });
    await start({});
  }
  function shutdown() {
    desired = false;
    stopping = true;
    if (restartTimer) { clearTimeout(restartTimer); restartTimer = null; }
    if (child) { try { child.kill('SIGTERM'); } catch { } }
  }
  return { start, stop, restart, configure, status, install, binaryInfo, autoStart, shutdown, loadConfig };
}

module.exports = { createTunnelManager, assetForPlatform };
