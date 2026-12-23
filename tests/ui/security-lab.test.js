// Security Lab: eight tools behind one strip of tabs. Keyhacks is drawn on the page, the
// others are one page in a frame that shows the tool it is told.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const { read } = require('./assets-page.js');

const TOOLS = { keyhacks: 'Keyhacks', jwt: 'JWT Analyzer', regex: 'Regex Workbench', depconf: 'Dependency Confusion', ssrf: 'SSRF Payloads', xss: 'XSS Cheat Sheet', dorks: 'Recon Dorks', takeover: 'Takeover Reference' };

function open(at, store = {}) {
  const visited = [at], told = [], parts = {}, asked = [];
  const element = () => ({
    dataset: {}, attrs: {}, on: {}, children: [], hidden: false, value: '', classes: new Set(),
    get classList() { return { toggle: (c, on) => this.classes[on ? 'add' : 'delete'](c) }; },
    set innerHTML(html) { this.html = html; this.children = [...html.matchAll(/id="([\w-]+)" data-sl="(\w+)"/g)].map(([, id, sl]) => Object.assign(part(id), { dataset: { sl } })); },
    setAttribute(k, v) { this.attrs[k] = String(v); }, getAttribute(k) { return this.attrs[k] ?? null; }, set src(v) { this.attrs.src = v; },
    addEventListener(type, fn) { this.on[type] = fn; }, scrollIntoView() {}, focus() { this.focused = true; },
    contentWindow: { postMessage: (m, to) => told.push([m.type, m.tab, to]) },
  });
  const part = (id) => (parts[id] ||= element());
  const window = { state: {}, localTokenGet: () => 't', setAuditorTokenCookies: (t) => asked.push(`cookie ${t}`), loadKeyhacks: (q) => asked.push(`keyhacks ${q}`) };
  vm.runInNewContext(read('pages/security-lab.js'), {
    window, setTimeout: (fn) => fn(), clearTimeout() {},
    document: { getElementById: part },
    location: { get pathname() { return visited.at(-1); }, origin: 'https://autoar.example.com' },
    history: { pushState: (_, __, url) => visited.push(url), replaceState: (_, __, url) => { visited[visited.length - 1] = url; } },
    localStorage: { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = v; } },
  });
  window.SecurityLabPage.load();
  const on = () => part('sl-tabs').children.filter((el) => el.classes.has('on')).map((el) => el.dataset.sl).join();
  return { window, part, visited, told, asked, store, on, click: (sl) => part('sl-tabs').on.click({ target: { closest: () => ({ dataset: { sl } }) } }) };
}

test('one strip with every tool, and a tool for every tab', () => {
  const p = open('/securitylab');
  assert.deepEqual([...p.part('sl-tabs').html.matchAll(/data-sl="(\w+)"[^>]*>([^<]+)</g)].map((m) => [m[1], m[2]]), Object.entries(TOOLS));
  const frame = read('securitylab/index.html');
  for (const tool of Object.keys(TOOLS).slice(1)) assert.match(frame, new RegExp(`id="panel-${tool}"`), tool);
  assert.doesNotMatch(frame, /class="tabs"/, 'no second strip');
  assert.match(read('index.html'), /id="sl-tabs"[^>]*role="tablist"|role="tablist"[^>]*id="sl-tabs"/);
});

test('an address opens its tool, a tab makes a step for Back', () => {
  const p = open('/securitylab/regex');
  assert.deepEqual([p.on(), p.part('securitylab-frame').attrs.src, p.part('sl-keyhacks').hidden, p.visited], ['regex', '/ui/securitylab/#regex', true, ['/securitylab/regex']]);
  p.click('xss');
  assert.deepEqual([p.on(), p.told.at(-1), p.visited], ['xss', ['securitylab-tab', 'xss', 'https://autoar.example.com'], ['/securitylab/regex', '/securitylab/xss']], 'the frame is not loaded again');
  p.click('keyhacks');
  assert.deepEqual([p.part('securitylab-frame').hidden, p.part('sl-keyhacks').hidden, p.asked.at(-1), p.store['sl.tool']], [true, false, 'keyhacks ', 'keyhacks']);
  p.visited.pop();
  p.window.SecurityLabPage.load();
  assert.equal(p.on(), 'xss');
});

test('the old address of Keyhacks leads to its tab, the bare one to the last tool', () => {
  for (const at of ['/keyhacks', '/ui/keyhacks/', '/securitylab', '/securitylab/none', '/securitylab/toString']) {
    const p = open(at);
    assert.deepEqual([p.on(), p.visited], ['keyhacks', ['/securitylab/keyhacks']], at);
  }
  assert.equal(open('/securitylab', { 'sl.tool': 'dorks' }).on(), 'dorks');
  assert.equal(open('/securitylab', { 'sl.tool': 'gone' }).on(), 'keyhacks');
});

test('the arrow keys walk over the tabs without filling the history', () => {
  const p = open('/securitylab/keyhacks');
  const key = (k) => { p.part('sl-tabs').on.keydown({ key: k, target: { dataset: { sl: p.on() } }, preventDefault() {} }); return p.on(); };
  assert.deepEqual([key('ArrowRight'), key('End'), key('ArrowRight'), key('ArrowLeft'), key('Home')], ['jwt', 'takeover', 'keyhacks', 'takeover', 'keyhacks']);
  assert.deepEqual([p.visited.length, p.part('sl-tab-keyhacks').focused, p.part('sl-tab-jwt').tabIndex], [1, true, -1]);
});
