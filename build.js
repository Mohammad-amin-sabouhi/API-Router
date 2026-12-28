#!/usr/bin/env node
/* FreeAPIkey build — bundles src/* + ui/* into a single deployable worker.js */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = __dirname;
const SRC = p => path.join(ROOT, 'src', p);
const UI = p => path.join(ROOT, 'ui', p);

function read(p) { return fs.readFileSync(p, 'utf8'); }

/* ---------- worker source parts ---------- */
const parts = [
  '00_head.js', '01_util.js', '02_db.js', '03_auth.js', '04_pricing.js',
  '04b_model_intel.js', '04c_features.js', '05_convert.js', '06_proxy.js', '07_admin_api.js',
  '08_public_api.js', '10_public_site.js',
];
let workerSrc = '';
for (const f of parts) workerSrc += read(SRC(f)) + '\n\n';

/* ---------- fonts (repo-local assets/, with a fallback to the sibling apipad checkout) ---------- */
const findFont = (name) => {
  const candidates = [
    path.join(ROOT, 'assets', name),
    path.join(ROOT, '..', 'apipad', 'apipad', 'assets', name),
  ];
  for (const c of candidates) if (fs.existsSync(c)) return c;
  throw new Error('missing font asset: ' + name);
};
const fontVazirB64 = fs.readFileSync(findFont('Vazirmatn-Variable.woff2')).toString('base64');
const fontJbB64 = fs.readFileSync(findFont('JetBrainsMono-Variable.woff2')).toString('base64');

const FAVICON = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#6D4CFF"/><stop offset="1" stop-color="#22D3EE"/></linearGradient></defs><rect x="2" y="2" width="60" height="60" rx="15" fill="url(#lg)"/><path fill="#fff" fill-rule="evenodd" d="M23 21.6 32.2 26.9v10.6L23 42.8l-9.2-5.3V26.9L23 21.6Zm0 3.7a6.7 6.7 0 1 0 0 13.4 6.7 6.7 0 0 0 0-13.4Z"/><rect x="30" y="29.4" width="23" height="5.2" rx="2.6" fill="#fff"/><rect x="43.5" y="34.6" width="3.4" height="8.2" rx="1.7" fill="#fff"/><rect x="37.4" y="34.6" width="3.4" height="5.6" rx="1.7" fill="#fff"/><path fill="#fff" d="m46.5 9.5 1.5 3.9 3.9 1.5-3.9 1.5-1.5 3.9-1.5-3.9-3.9-1.5 3.9-1.5 1.5-3.9Z"/></svg>`;

/* ---------- assets bundle ---------- */
const html = read(UI('admin.html'));
const css = read(UI('admin.css'));
const jsBundle = [
  'i18n.js', 'presets.js', 'icons.js', 'admin1.js', 'admin2.js',
].map(f => read(UI(f))).join('\n\n');
const js = `(function(){\n${jsBundle}\n})();`;

const publicHtml = read(UI('public.html'));
const publicCss = read(UI('public.css'));
const publicJs = `(function(){\n${read(UI('public.js'))}\n})();`;

const assetsBlock = `
/* ============ embedded assets (generated at build time) ============ */
const ASSETS = {
  html: ${JSON.stringify(html)},
  css: ${JSON.stringify(css)},
  js: ${JSON.stringify(js)},
  publicHtml: ${JSON.stringify(publicHtml)},
  publicCss: ${JSON.stringify(publicCss)},
  publicJs: ${JSON.stringify(publicJs)},
  favicon: ${JSON.stringify(FAVICON)},
};
const FONT_VAZIR = bytesFromB64(${JSON.stringify(fontVazirB64)});
const FONT_JBMONO = bytesFromB64(${JSON.stringify(fontJbB64)});
`;

/* ---------- assemble ---------- */
workerSrc += assetsBlock + '\n' + read(SRC('09_router.js'));

/* sanity checks */
if (!/export default/.test(workerSrc)) throw new Error('missing export default');
const openTags = (workerSrc.match(/`/g) || []).length;
console.log('backtick count (should be even):', openTags);

const outDir = path.join(ROOT, 'dist');
fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(path.join(outDir, 'worker.js'), workerSrc);
fs.writeFileSync(path.join(outDir, 'package.json'), JSON.stringify({ type: 'module' }, null, 2));
/* keep the repo's cloudflare/ copy in sync (single-file deploy artifact) */
const cfDir = path.join(ROOT, 'cloudflare');
fs.mkdirSync(cfDir, { recursive: true });
fs.writeFileSync(path.join(cfDir, 'worker.js'), workerSrc);
fs.writeFileSync(path.join(cfDir, 'package.json'), JSON.stringify({ type: 'module' }, null, 2));

/* ---------- Node.js self-host build (server / own PC) ----------
   Same engine, wrapped as CommonJS: `module.exports = { fetch, scheduled }`. */
const nodeCore = workerSrc.replace('export default {', 'module.exports = {');
const nodeOutDir = path.join(ROOT, 'node');
fs.mkdirSync(nodeOutDir, { recursive: true });
fs.writeFileSync(path.join(nodeOutDir, 'core.js'), nodeCore);
fs.writeFileSync(path.join(nodeOutDir, 'package.json'), JSON.stringify({
  name: 'api-router',
  version: '3.2.0',
  description: 'API Router — self-hosted LLM gateway (same engine as the Cloudflare Worker)',
  main: 'server.js',
  scripts: { start: 'node server.js', tunnel: 'node server.js --tunnel', test: 'node ../test/node_e2e.mjs' },
  engines: { node: '>=22.5' },
  license: 'MIT',
  private: true,
}, null, 2));

/* node syntax check */
new Function(workerSrc.replace('export default', 'var __x =')); // throws on syntax error? Function ctor doesn't allow export — strip it
new Function(nodeCore); // CJS bundle must parse as a plain script
console.log('OK  dist/worker.js  size:', (workerSrc.length / 1024).toFixed(1), 'KB');
console.log('OK  node/core.js    size:', (nodeCore.length / 1024).toFixed(1), 'KB');
