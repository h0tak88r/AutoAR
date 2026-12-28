// The end of the menu shows the picture that Settings names, and nothing where it names none.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ui = path.resolve(__dirname, '../../internal/api/ui');
const src = fs.readFileSync(path.join(ui, 'pages/dashboard-bootstrap.js'), 'utf8');

async function start(answer) {
  const asked = [];
  const img = { src: '', removeAttribute(k) { this[k] = ''; } }, box = { hidden: true, firstElementChild: img }, gone = [];
  const state = { config: { auth_enabled: false }, loading: {}, error: {}, _bootMe: { username: 'ann', role: 'member' } };
  const window = {
    API: '', state, addEventListener() {}, updateClock() {}, localTokenGet: () => 'tok', localTokenClear() {}, showAuthGate() {}, hideAuthGate() {}, wireAuthForm() {}, wireShellOnce() {},
    pathScanId: () => null, viewForPath: () => 'overview', navigateTo() {}, startMetricsPolling() {}, loadConfig: async () => {}, loadStats: async () => {}, apiFetch: async () => ({ username: 'ann', role: 'member' }),
    buildAuthHeaders: async () => ({ Authorization: 'Bearer tok' }),
  };
  const fetch = async (url, o = {}) => {
    if (!url.includes('menu-picture')) return { status: 200, ok: true, json: async () => ({ username: 'ann', role: 'member' }) };
    asked.push([url, o.headers.Authorization]);
    if (answer instanceof Error) throw answer;
    return { status: answer, blob: async () => 'picture' };
  };
  vm.runInNewContext(src, {
    window, console, fetch, setInterval: () => 0, location: { pathname: '/' }, URL: { createObjectURL: (b) => `blob:${b}`, revokeObjectURL: (u) => gone.push(u) },
    document: { getElementById: (id) => (id === 'menu-picture' ? box : null) },
  });
  await window.DashboardBootstrapPage.boot();
  await new Promise((r) => setTimeout(r, 5));
  return { img, box, asked, gone, again: async (a) => { answer = a; await window.showMenuPicture(); } };
}

test('the picture is asked for with the session and shown, and a change shows at once', async () => {
  const x = await start(200);
  assert.deepEqual(x.asked, [['/api/menu-picture', 'Bearer tok']]);
  assert.deepEqual([x.box.hidden, x.img.src], [false, 'blob:picture']);
  await x.again(204);
  assert.deepEqual([x.box.hidden, x.img.src, x.gone], [true, '', ['blob:picture']]);
});

test('without a picture the menu stays as it is', async () => {
  for (const answer of [204, 500, new Error('offline')]) {
    const x = await start(answer);
    assert.deepEqual([x.box.hidden, x.img.src], [true, '']);
  }
  const html = fs.readFileSync(path.join(ui, 'index.html'), 'utf8');
  assert.match(html, /<\/nav>\s*<div class="menu-picture" id="menu-picture" hidden><img alt=""><\/div>\s*<div class="sidebar-footer">/);
});
