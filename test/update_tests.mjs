/* API Router v3.1 — self-update tests: updater module, tar.gz extraction,
   GitHub check/apply, boot auto-update, admin API, --update CLI. */
import { spawn, spawnSync } from 'child_process';
import http from 'http';
import fs from 'fs';
import os from 'os';
import path from 'path';
import zlib from 'zlib';
import { fileURLToPath } from 'url';

const NODE_DIR = fileURLToPath(new URL('../node', import.meta.url));
const ROOT_DIR = fileURLToPath(new URL('..', import.meta.url));
let PASS = 0, FAIL = 0;
const ok = (cond, name) => { if (cond) { PASS++; console.log('  ✓', name); } else { FAIL++; console.error('  ✗ FAIL:', name); } };

const TMP = path.join(os.tmpdir(), 'api-router-upd-test-' + Date.now());
fs.mkdirSync(TMP, { recursive: true });

/* ---------- tar.gz fixture builder ---------- */
function tarHeader(name, size) {
  const buf = Buffer.alloc(512);
  buf.write(name, 0, 100, 'utf8');
  buf.write('0000644\0', 100, 8, 'ascii');
  buf.write('0000000\0', 108, 8, 'ascii');
  buf.write('0000000\0', 116, 8, 'ascii');
  buf.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii');
  buf.write('00000000000\0', 136, 12, 'ascii');
  buf.write('        ', 148, 8, 'ascii');
  buf.write('0', 156, 1, 'ascii');
  buf.write('ustar\0', 257, 6, 'ascii');
  buf.write('00', 263, 2, 'ascii');
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += buf[i];
  buf.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
  return buf;
}
function makeTarGz(entries) {
  const chunks = [];
  for (const [name, content] of entries) {
    const data = Buffer.from(content);
    chunks.push(tarHeader(name, data.length));
    chunks.push(data);
    const pad = (512 - (data.length % 512)) % 512;
    if (pad) chunks.push(Buffer.alloc(pad));
  }
  chunks.push(Buffer.alloc(1024));
  return zlib.gzipSync(Buffer.concat(chunks));
}

const NEW_SHA = 'a'.repeat(40);
const NEW_VERSION = '9.9.9';
const TARBALL = makeTarGz([
  ['API-Router-main/README.md', '# root readme (ignored)'],
  ['API-Router-main/node/package.json', JSON.stringify({ name: 'api-router', version: NEW_VERSION }, null, 2)],
  ['API-Router-main/node/server.js', '// updated server ' + NEW_VERSION + '\n'],
  ['API-Router-main/node/core.js', '// updated core ' + NEW_VERSION + '\n'],
  ['API-Router-main/node/data/should-not-copy.txt', 'nope'],
  ['API-Router-main/node/../evil.txt', 'evil'],
]);

/* ---------- mock GitHub API / raw / codeload ---------- */
let apiHits = 0, rawHits = 0, tarHits = 0;
const mock = http.createServer((req, res) => {
  if (req.url === '/repos/test/repo/commits/main') {
    apiHits++;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ sha: NEW_SHA, commit: { committer: { date: '2026-12-28T00:00:00Z' } } }));
  }
  if (req.url === `/test/repo/${NEW_SHA}/node/package.json` || req.url === '/test/repo/main/node/package.json') {
    rawHits++;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ name: 'api-router', version: NEW_VERSION }));
  }
  if (req.url === `/test/repo/tar.gz/${NEW_SHA}` || req.url === '/test/repo/tar.gz/refs/heads/main') {
    tarHits++;
    res.writeHead(200, { 'Content-Type': 'application/gzip', 'Content-Length': TARBALL.length });
    return res.end(TARBALL);
  }
  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'not_found' }));
});
await new Promise(r => mock.listen(0, '127.0.0.1', r));
const MOCK_BASE = 'http://127.0.0.1:' + mock.address().port;

const updEnv = (extra = {}) => ({
  UPDATE_REPO: 'test/repo', UPDATE_BRANCH: 'main',
  UPDATE_API_BASE: MOCK_BASE, UPDATE_RAW_BASE: MOCK_BASE, UPDATE_CODELOAD_BASE: MOCK_BASE,
  UPDATE_RESTART: '0', UPDATE_BOOT_DELAY_MS: '50',
  ...extra,
});

let serverProc = null;
function runCli(args, opts) {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, args, { ...opts, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '', err = '';
    p.stdout.on('data', d => out += d);
    p.stderr.on('data', d => err += d);
    p.on('exit', (code) => resolve({ status: code, stdout: out, stderr: err }));
    p.on('error', (e) => resolve({ status: -1, stdout: out, stderr: String(e) }));
  });
}
try {
  const { createUpdater, cmpSemver, parseTar, extractNodeFiles } = await import('../node/updater.js');

  console.log('== updater: unit ==');
  ok(cmpSemver('3.1.0', '3.0.0') > 0 && cmpSemver('3.0.0', '3.0.0') === 0 && cmpSemver('3.0.0', '3.0.1') < 0, 'cmpSemver compares versions');
  const entries = parseTar(zlib.gunzipSync(TARBALL));
  ok(entries.length >= 5 && entries.some(e => e.name.endsWith('node/server.js')), 'parseTar reads tar entries');
  const exDir = path.join(TMP, 'extract');
  fs.mkdirSync(exDir, { recursive: true });
  const files = extractNodeFiles(zlib.gunzipSync(TARBALL), exDir);
  ok(files.includes('server.js') && files.includes('package.json'), 'extractNodeFiles extracts node/ files');
  ok(!files.some(f => f.startsWith('data/') || f.includes('..')), 'extractNodeFiles skips data/ and path traversal');
  ok(!fs.existsSync(path.join(TMP, 'evil.txt')), 'path traversal entry was not written');

  // local app dir
  const appDir = path.join(TMP, 'app-unit');
  const dataDir = path.join(TMP, 'data-unit');
  fs.mkdirSync(appDir, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });
  fs.writeFileSync(path.join(appDir, 'package.json'), JSON.stringify({ name: 'api-router', version: '1.0.0' }));
  fs.writeFileSync(path.join(appDir, 'server.js'), '// old server\n');
  fs.writeFileSync(path.join(appDir, 'core.js'), '// old core\n');
  fs.writeFileSync(path.join(dataDir, 'router.db'), 'DB-MARKER');

  let restarted = 0;
  const up = createUpdater({
    appDir, dataDir, env: updEnv(),
    canRestart: () => true,
    restart: () => { restarted++; return true; },
  });
  const st0 = up.status();
  ok(st0.supported && st0.enabled && st0.current.version === '1.0.0', 'status reports local version');
  const st1 = await up.check();
  ok(st1.available && st1.latest.version === NEW_VERSION && st1.latest.commit === NEW_SHA, 'check detects newer version + commit');
  ok(apiHits > 0 && rawHits > 0, 'check queried GitHub API + raw package.json');
  const res = await up.apply();
  ok(res.updated === true && tarHits > 0, 'apply downloaded and applied the archive');
  ok(fs.readFileSync(path.join(appDir, 'server.js'), 'utf8').includes('updated server ' + NEW_VERSION), 'server.js replaced');
  ok(fs.readFileSync(path.join(appDir, 'core.js'), 'utf8').includes('updated core ' + NEW_VERSION), 'core.js replaced');
  ok(fs.readFileSync(path.join(dataDir, 'router.db'), 'utf8') === 'DB-MARKER', 'data/ preserved during update');
  ok(!fs.existsSync(path.join(appDir, 'data')), 'archive data/ folder not copied into app dir');
  const verFile = JSON.parse(fs.readFileSync(path.join(appDir, '.version.json'), 'utf8'));
  ok(verFile.version === NEW_VERSION && verFile.commit === NEW_SHA, '.version.json written with version + commit');
  const st2 = await up.check();
  ok(st2.available === false && st2.current.version === NEW_VERSION, 'check after apply reports up to date');
  ok(restarted === 0 && st2.pendingRestart === true, 'UPDATE_RESTART=0 keeps pendingRestart without restarting');
  const cfg = up.configure({ autoUpdate: false });
  ok(cfg.autoUpdate === false && JSON.parse(fs.readFileSync(path.join(dataDir, 'update.json'), 'utf8')).autoUpdate === false, 'configure persists autoUpdate in data/update.json');

  // restart callback when allowed
  const appDir2 = path.join(TMP, 'app-restart');
  fs.mkdirSync(appDir2, { recursive: true });
  fs.writeFileSync(path.join(appDir2, 'package.json'), JSON.stringify({ name: 'api-router', version: '1.0.0' }));
  let restarted2 = 0;
  const up2 = createUpdater({
    appDir: appDir2, dataDir: path.join(TMP, 'data-restart'),
    env: updEnv({ UPDATE_RESTART: '1' }),
    canRestart: () => true,
    restart: () => { restarted2++; return true; },
  });
  await up2.check();
  await up2.apply();
  ok(up2.restart() === true && restarted2 === 1, 'restart() invokes the restart callback when allowed');

  // same version, different commit
  const appDir3 = path.join(TMP, 'app-commit');
  fs.mkdirSync(appDir3, { recursive: true });
  fs.writeFileSync(path.join(appDir3, 'package.json'), JSON.stringify({ name: 'api-router', version: NEW_VERSION }));
  fs.writeFileSync(path.join(appDir3, '.version.json'), JSON.stringify({ version: NEW_VERSION, commit: 'b'.repeat(40) }));
  const up3 = createUpdater({ appDir: appDir3, dataDir: path.join(TMP, 'data-commit'), env: updEnv() });
  const st3 = await up3.check();
  ok(st3.available === true, 'same version with a different commit is detected as an update');

  // autoStart applies on boot
  const appDir4 = path.join(TMP, 'app-auto');
  fs.mkdirSync(appDir4, { recursive: true });
  fs.writeFileSync(path.join(appDir4, 'package.json'), JSON.stringify({ name: 'api-router', version: '1.0.0' }));
  fs.writeFileSync(path.join(appDir4, 'server.js'), '// old\n');
  fs.writeFileSync(path.join(appDir4, 'core.js'), '// old\n');
  const up4 = createUpdater({ appDir: appDir4, dataDir: path.join(TMP, 'data-auto'), env: updEnv({ UPDATE_BOOT_DELAY_MS: '30' }), canRestart: () => false });
  up4.autoStart();
  let autoDone = false;
  for (let i = 0; i < 40; i++) {
    await new Promise(r => setTimeout(r, 100));
    if (fs.existsSync(path.join(appDir4, '.version.json'))) { autoDone = true; break; }
  }
  up4.stop();
  ok(autoDone && fs.readFileSync(path.join(appDir4, 'server.js'), 'utf8').includes('updated server ' + NEW_VERSION), 'autoStart checks and applies update on boot');

  console.log('== updater: --update CLI ==');
  const cliDir = path.join(TMP, 'app-cli');
  fs.mkdirSync(cliDir, { recursive: true });
  fs.copyFileSync(path.join(NODE_DIR, 'server.js'), path.join(cliDir, 'server.js'));
  fs.copyFileSync(path.join(NODE_DIR, 'updater.js'), path.join(cliDir, 'updater.js'));
  fs.writeFileSync(path.join(cliDir, 'package.json'), JSON.stringify({ name: 'api-router', version: '1.0.0' }));
  const cliEnv = { ...process.env, ...updEnv(), DATA_DIR: path.join(TMP, 'data-cli') };
  const r1 = await runCli(['server.js', '--update'], { cwd: cliDir, env: cliEnv, timeout: 30000 });
  ok(r1.status === 0 && /Updated to v9\.9\.9/.test(r1.stdout || ''), '--update CLI applies update and exits 0');
  ok(fs.existsSync(path.join(cliDir, '.version.json')) && JSON.parse(fs.readFileSync(path.join(cliDir, '.version.json'), 'utf8')).version === NEW_VERSION, '--update CLI writes .version.json');
  fs.copyFileSync(path.join(NODE_DIR, 'server.js'), path.join(cliDir, 'server.js'));
  const r2 = await runCli(['server.js', '--update'], { cwd: cliDir, env: cliEnv, timeout: 30000 });
  ok(r2.status === 0 && /Already up to date/.test(r2.stdout || ''), '--update CLI reports up to date');
  const help = spawnSync(process.execPath, [path.join(NODE_DIR, 'server.js'), '--help'], { encoding: 'utf8', timeout: 15000 });
  ok(help.status === 0 && help.stdout.includes('--no-update') && help.stdout.includes('--update'), 'CLI --help lists update options');

  console.log('== updater: server boot + admin API ==');
  const srvApp = path.join(TMP, 'app-server');
  const srvData = path.join(TMP, 'data-server');
  fs.mkdirSync(srvApp, { recursive: true });
  fs.mkdirSync(srvData, { recursive: true });
  for (const f of ['server.js', 'core.js', 'updater.js', 'tunnel.js', 'proxy_fetch.js']) {
    fs.copyFileSync(path.join(NODE_DIR, f), path.join(srvApp, f));
  }
  fs.writeFileSync(path.join(srvApp, 'package.json'), JSON.stringify({ name: 'api-router', version: '1.0.0' }));
  fs.writeFileSync(path.join(srvData, 'marker.txt'), 'PRESERVE-ME');
  const PORT = 18797;
  const srvEnv = {
    ...process.env, ...updEnv({ UPDATE_BOOT_DELAY_MS: '150', UPDATE_INTERVAL_MINUTES: '60' }),
    PORT: String(PORT), HOST: '127.0.0.1', DATA_DIR: srvData, ADMIN_PASSWORD: 'testpass123',
  };
  serverProc = spawn(process.execPath, ['server.js', '--no-proxy'], { cwd: srvApp, env: srvEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  let srvOut = '';
  serverProc.stdout.on('data', d => { srvOut += d.toString(); });
  serverProc.stderr.on('data', d => { srvOut += d.toString(); });
  const base = 'http://127.0.0.1:' + PORT;
  let srvUp = false;
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(base + '/healthz'); if (r.ok) { srvUp = true; break; } } catch { }
    await new Promise(r => setTimeout(r, 250));
  }
  ok(srvUp, 'server started from temp app dir');
  if (!srvUp) console.error('--- server output ---\n' + srvOut);
  let bootUpdated = false;
  for (let i = 0; i < 60; i++) {
    try {
      const v = JSON.parse(fs.readFileSync(path.join(srvApp, '.version.json'), 'utf8'));
      if (v.version === NEW_VERSION) { bootUpdated = true; break; }
    } catch { }
    await new Promise(r => setTimeout(r, 200));
  }
  ok(bootUpdated, 'boot auto-update applied new version');
  ok(fs.readFileSync(path.join(srvApp, 'server.js'), 'utf8').includes('updated server ' + NEW_VERSION), 'boot auto-update replaced server.js');
  ok(fs.readFileSync(path.join(srvData, 'marker.txt'), 'utf8') === 'PRESERVE-ME' && fs.existsSync(path.join(srvData, 'router.db')), 'boot auto-update preserved data dir');
  if (!srvUp) throw new Error('server did not start: ' + srvOut);
  const login = await fetch(base + '/api/admin/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: 'testpass123' }) });
  const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
  const H = { cookie, 'X-API-Panel-Admin': '1', 'Content-Type': 'application/json' };
  let r = await fetch(base + '/api/admin/update', { headers: H });
  let j = await r.json();
  ok(j.ok && j.supported === true && j.current.version === NEW_VERSION && j.available === false, 'GET /api/admin/update reports updated version');
  r = await fetch(base + '/api/admin/system', { headers: H });
  j = await r.json();
  ok(j.ok && j.update && j.update.supported === true && j.update.current.version === NEW_VERSION, 'system endpoint includes update info');
  r = await fetch(base + '/api/admin/update', { method: 'POST', headers: H, body: JSON.stringify({ action: 'check' }) });
  j = await r.json();
  ok(j.ok && j.available === false && !j.lastError, 'POST /api/admin/update check works');
  r = await fetch(base + '/api/admin/update', { method: 'POST', headers: H, body: JSON.stringify({ action: 'config', autoUpdate: false }) });
  j = await r.json();
  ok(j.ok && j.autoUpdate === false && JSON.parse(fs.readFileSync(path.join(srvData, 'update.json'), 'utf8')).autoUpdate === false, 'POST /api/admin/update config persists autoUpdate');
  r = await fetch(base + '/api/admin/update', { method: 'POST', headers: H, body: JSON.stringify({ action: 'apply' }) });
  j = await r.json();
  ok(j.ok && j.updated === false && j.restarted === false, 'POST /api/admin/update apply is a no-op when up to date');

  console.log('== install scripts ==');
  const bashCheck = spawnSync('bash', ['-n', path.join(ROOT_DIR, 'install.sh')], { encoding: 'utf8' });
  ok(bashCheck.status === 0, 'install.sh passes bash syntax check');
  const shText = fs.readFileSync(path.join(ROOT_DIR, 'install.sh'), 'utf8');
  ok(shText.includes('api.github.com/repos/') && shText.includes('codeload.github.com/') && shText.includes('.version.json'), 'install.sh queries GitHub, downloads archive and writes .version.json');
  const psText = fs.readFileSync(path.join(ROOT_DIR, 'install.ps1'), 'utf8');
  ok(psText.includes('api.github.com/repos/') && psText.includes('codeload.github.com/') && psText.includes('.version.json'), 'install.ps1 queries GitHub, downloads archive and writes .version.json');
  const instDoc = fs.readFileSync(path.join(ROOT_DIR, 'INSTALL.md'), 'utf8');
  ok(instDoc.includes('install.sh | bash') && instDoc.includes('install.ps1 | iex'), 'INSTALL.md contains one-line install commands');
  ok(shText.includes('api-router') && shText.includes('exec node server.js --open') && shText.includes('.local/bin'), 'install.sh installs the api-router launcher on PATH');
  ok(psText.includes('api-router.cmd') && psText.includes('node server.js --open') && psText.includes('SetEnvironmentVariable("Path"'), 'install.ps1 installs the api-router command and adds it to PATH');
  ok(instDoc.includes('api-router'), 'INSTALL.md documents the api-router command');
} finally {
  if (serverProc) {
    try { serverProc.kill('SIGINT'); } catch { }
    await new Promise(res => { serverProc.on('exit', res); setTimeout(res, 2500); });
    try { serverProc.kill('SIGKILL'); } catch { }
  }
  mock.close();
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { }
}

console.log(`\n===== UPDATE RESULT: ${PASS} passed, ${FAIL} failed =====`);
process.exit(FAIL ? 1 : 0);
