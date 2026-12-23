// Settings ▸ Hunt connectors: the list of the MCP servers, the form for one, and that a
// saved value is never shown and never lost.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui');
const read = (f) => fs.readFileSync(path.join(uiDir, f), 'utf8');
const plain = (v) => JSON.parse(JSON.stringify(v));
const EVIL = '"><img src=x onerror=alert(1)>';

// El is an element with what the page uses of one, and a parser for the HTML it writes.
const decode = (s) => s.replace(/&(lt|gt|quot|#39|#x27|amp);/g, (_, e) => ({ lt: '<', gt: '>', quot: '"', amp: '&' }[e] || "'"));
const kebab = (k) => 'data-' + k.replace(/[A-Z]/g, (c) => '-' + c.toLowerCase());
class El {
  constructor(tag, attrs = {}) { Object.assign(this, { tag, attrs, children: [], on: {}, parentElement: null }); }
  get dataset() { return new Proxy(this.attrs, { get: (a, k) => a[kebab(k)], set: (a, k, v) => { a[kebab(k)] = String(v); return true; } }); }
  get hidden() { return 'hidden' in this.attrs; }
  set hidden(on) { if (on) this.attrs.hidden = ''; else delete this.attrs.hidden; }
  get checked() { return 'checked' in this.attrs; }
  set checked(on) { if (on) this.attrs.checked = ''; else delete this.attrs.checked; }
  get value() { return this.typed ?? (this.tag === 'textarea' ? this.textContent : this.attrs.value || ''); }
  set value(v) { this.typed = String(v); }
  get placeholder() { return this.attrs.placeholder; }
  set placeholder(v) { this.attrs.placeholder = v; }
  get className() { return this.attrs.class || ''; }
  set className(v) { this.attrs.class = v; }
  get textContent() { return this.children.map((c) => (typeof c === 'string' ? c : c.textContent)).join(''); }
  set textContent(v) { this.children = [String(v)]; }
  get lastElementChild() { return this.children.filter((c) => c instanceof El).at(-1); }
  get innerHTML() { return this.written || ''; }
  set innerHTML(html) { this.written = html; this.children = []; this.insertAdjacentHTML('beforeend', html); }
  insertAdjacentHTML(_, html) {
    let at = this;
    for (const [all, close, tag, attrs, text] of html.matchAll(/<(\/?)([a-z0-9]+)((?:\s+[^\s=<>"]+(?:="[^"]*")?)*)\s*\/?>|([^<]+)/g)) {
      if (text) at.children.push(decode(text));
      else if (close) at = at.parentElement;
      else {
        const el = new El(tag, Object.fromEntries(Array.from(attrs.matchAll(/([^\s=]+)(?:="([^"]*)")?/g), ([, k, v]) => [k, decode(v || '')])));
        el.parentElement = at;
        at.children.push(el);
        if (!/^(input|img|br)$/.test(tag) && !all.endsWith('/>')) at = el;
      }
    }
    assert.equal(at, this, 'every tag is closed');
  }
  matches(sel) {
    const [, tag, rest] = sel.match(/^([a-z0-9]*)(.*)$/);
    return (!tag || tag === this.tag) && Array.from(rest.matchAll(/#([\w-]+)|\.([\w-]+)|\[([\w-]+)(?:="([^"]*)")?\]/g))
      .every(([, id, cls, attr, v]) => (id ? this.attrs.id === id : cls ? this.className.split(' ').includes(cls) : attr in this.attrs && (v === undefined || this.attrs[attr] === v)));
  }
  querySelectorAll(sel) {
    const [first, ...more] = sel.split(' ');
    const hits = this.children.flatMap((c) => (c instanceof El ? [...(c.matches(first) ? [c] : []), ...c.querySelectorAll(first)] : []));
    return more.length ? hits.flatMap((h) => h.querySelectorAll(more.join(' '))) : hits;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  closest(sel) { return this.matches(sel) ? this : this.parentElement && this.parentElement.closest(sel); }
  setAttribute(k, v) { this.attrs[k] = v; }
  addEventListener(type, fn) { this.on[type] = fn; }
  remove() { this.parentElement.children = this.parentElement.children.filter((c) => c !== this); }
  focus() {}
}

// open is the page over a pretend server. answer: what the server says to a request.
async function open(connectors, { sensitive = false, answer = {} } = {}) {
  const calls = [], asked = [];
  const root = new El('div');
  const call = (method) => async (route, body) => {
    calls.push([method, route, ...(body ? [plain(body)] : [])]);
    const a = answer[`${method} ${route}`];
    if (a instanceof Error) throw a;
    return a || (method === 'GET' ? { connectors: plain(connectors), sensitive_allowed: sensitive } : {});
  };
  const window = { uiIcon: (name) => `<svg data-i="${name}"></svg>`, showToast() {},
    apiFetch: call('GET'), apiPost: call('POST'), apiPatch: call('PATCH'), apiDelete: call('DELETE') };
  const ctx = { window, document: { getElementById: (id) => root.querySelector(`#${id}`) }, CSS: { escape: (s) => s }, console };
  for (const f of ['html-escape.js', 'hunt-connectors.js']) {
    vm.runInNewContext(read(`pages/${f}`), ctx, { filename: f });
    window.esc = window.HtmlEscapePage.esc;
  }
  const p = {
    root, calls, asked, confirm: true,
    sent: () => calls.filter(([method]) => method !== 'GET'),
    row: (id) => root.querySelector(`[data-hc-id="${id}"]`),
    text: (el) => el.children.map((c) => (typeof c === 'string' ? c : p.text(c))).join(' ').replace(/\s+/g, ' ').trim(),
    result: (el = root.querySelector('#hc-form')) => el.querySelector('.hc-result').textContent,
    fire: async (type, target) => { root.on[type]({ target, preventDefault() {} }); await new Promise(setImmediate); },
    click: (act, at = root) => p.fire('click', at.querySelector(`button[data-hc="${act}"]`)),
    type: (key) => p.fire('click', root.querySelector(`[data-hc-type="${key}"]`)),
    set: async (id, value) => { root.querySelector(`#${id}`).value = value; await p.fire('input', root.querySelector(`#${id}`)); },
    pairs: () => root.querySelectorAll('.hc-pair').map((r) => r.querySelectorAll('input')),
    save: () => p.fire('submit', root.querySelector('#hc-form')),
  };
  window.uiConfirm = async (text) => { asked.push(text); return p.confirm; };
  root.innerHTML = window.HuntConnectorsPage.html();
  await window.HuntConnectorsPage.load();
  return p;
}

const command = { id: 'files', name: 'files', kind: 'mcp_server', transport: 'stdio', command: 'npx', args: ['-y', '/my files'], enabled: true, timeout: 300, description: 'Reads files.', values: ['API_KEY'], tools: ['look', 'send'] };
const remote = { id: 'mcp_server_scan', name: 'scan', kind: 'mcp_server', transport: 'http', endpoint: 'https://a.example/mcp?key=***', enabled: false, timeout: 120, values: ['X-Key'] };

test('the list shows what each server is, and the names of its values and tools', async () => {
  const p = await open([command, remote, { ...remote, id: 'sms', name: 'sms', transport: 'sse', sensitive: true },
    { id: 'old', name: 'old', kind: 'mcp_server', error: 'enter it again' }, { id: 'phone', name: 'phone', kind: 'temp_phone', enabled: true }]);
  const files = p.row('files');
  assert.match(p.text(files), /^files Command npx -y "\/my files" Reads files\. Variables: API_KEY · values saved 2 tools look send Test Edit Remove$/);
  assert.ok(files.querySelector('svg[data-i="terminal"]') && files.querySelector('details'));
  assert.equal(files.querySelector('[role="switch"]').checked, true);
  const scan = p.row('mcp_server_scan');
  assert.match(p.text(scan), /^scan Remote \(HTTP\) https:\/\/a\.example\/mcp\?key=\*\*\* Headers: X-Key · values saved No tools seen yet/);
  assert.ok(scan.querySelector('svg[data-i="globe"]'));
  assert.equal(scan.querySelector('[role="switch"]').checked, false);
  assert.match(p.text(p.row('sms')), /Remote \(SSE\) Sensitive .*Off for hunts: AUTOAR_HUNT_ALLOW_SENSITIVE=1 is not set/);
  // One that does not open is entered again; what no hunt ever used can only go.
  const buttons = (id) => p.row(id).querySelectorAll('button').map((b) => b.dataset.hc).join();
  assert.equal(buttons('old'), 'edit,remove');
  assert.match(p.text(p.row('old')), /enter it again/);
  assert.equal(buttons('phone'), 'remove');
  assert.match(p.text(p.row('phone')), /no hunt uses it/);
  const allowed = await open([{ ...remote, sensitive: true }], { sensitive: true });
  assert.match(allowed.text(allowed.root), /Every call waits for an approval/);
  assert.match((await open([])).root.textContent, /No server yet/);
});

test('names, addresses and tools are escaped', async () => {
  const p = await open([{ ...command, name: EVIL, command: EVIL, args: [EVIL], description: EVIL, values: [EVIL], tools: [EVIL] },
    { ...remote, endpoint: EVIL }, { id: EVIL, name: 'x', error: EVIL }]);
  await p.click('edit', p.row('files'));
  assert.equal(p.root.querySelector('img'), null);
});

test('the switch, the test and the removal of a server', async () => {
  const broken = new Error('no key');
  const p = await open([command, remote], { answer: { 'POST /api/hunt/connectors/test': { ok: true, tools: ['one'] }, 'PATCH /api/hunt/connectors/files/enabled': broken } });
  const box = p.row('mcp_server_scan').querySelector('[role="switch"]');
  box.checked = true;
  await p.fire('change', box);
  assert.deepEqual(p.sent(), [['PATCH', '/api/hunt/connectors/mcp_server_scan/enabled', { enabled: true }]]);
  // A switch that did not work goes back and says why.
  const stuck = p.row('files').querySelector('[role="switch"]');
  stuck.checked = false;
  await p.fire('change', stuck);
  assert.equal(stuck.checked, true);
  assert.equal(p.result(p.row('files')), 'no key');

  await p.click('test', p.row('files'));
  assert.deepEqual(p.sent().at(-1), ['POST', '/api/hunt/connectors/test', { id: 'files' }]);
  assert.equal(p.result(p.row('files')), 'It works: 1 tool.');
  assert.match(p.text(p.row('files')), /1 tool one/);

  const before = p.sent().length;
  p.confirm = false;
  await p.click('remove', p.row('files'));
  assert.equal(p.sent().length, before);
  p.confirm = true;
  await p.click('remove', p.row('files'));
  assert.deepEqual(p.asked, ['Remove files?', 'Remove files?']);
  assert.deepEqual(p.sent().at(-1), ['DELETE', '/api/hunt/connectors/files']);
});

test('a new command and a new remote server', async () => {
  const p = await open([]);
  await p.click('add');
  assert.equal(p.root.querySelector('#hc-list').hidden, true);
  const shown = () => p.root.querySelectorAll('[data-hc-for]').filter((el) => !el.hidden).map((el) => el.dataset.hcFor).join();
  assert.equal(shown(), 'stdio');
  assert.match(p.root.querySelector('#hc-where').textContent, /hunt engine's container.*scope guard.*AUTOAR_HUNT_ALLOW_HOSTS/);
  await p.set('hc-name', 'files');
  await p.set('hc-command', 'npx');
  await p.set('hc-args', '-y\n\n/my files\n');
  await p.click('pair');
  await p.click('pair'); // left empty
  p.pairs()[0][0].value = 'API_KEY';
  p.pairs()[0][1].value = 'secret';
  await p.save();
  assert.deepEqual(p.sent(), [['POST', '/api/hunt/connectors', { id: '', name: 'files', transport: 'stdio', env: { API_KEY: 'secret' }, description: '', timeout: 120,
    enabled: true, sensitive: false, command: 'npx', args: ['-y', '/my files'] }]]);
  assert.equal(p.root.querySelector('#hc-form').hidden, true);
  assert.equal(p.root.querySelector('#hc-form').textContent, '', 'the value is gone from the page');

  await p.click('add');
  await p.type('sse');
  assert.equal(shown(), 'remote');
  assert.match(p.text(p.root.querySelector('#hc-pair-add')), /Add header/);
  await p.set('hc-name', 'events');
  await p.set('hc-endpoint', ' https://a.example/sse ');
  await p.set('hc-timeout', '600');
  p.root.querySelector('#hc-enabled').checked = false;
  await p.click('try');
  assert.deepEqual(p.sent().at(-1), ['POST', '/api/hunt/connectors/test', { id: '', name: 'events', transport: 'sse', env: {}, description: '', timeout: 600,
    enabled: false, sensitive: false, endpoint: 'https://a.example/sse' }]);
  assert.equal(p.root.querySelector('#hc-form').hidden, false, 'a test saves nothing');
});

test('an edit keeps the saved values, and says when they have to be entered again', async () => {
  const p = await open([command, { ...remote, values: ['X-Key', 'X-Old'] }]);
  await p.click('edit', p.row('mcp_server_scan'));
  const places = () => p.pairs().map(([, value]) => value.placeholder);
  assert.deepEqual(p.pairs().map(([name, value]) => [name.value, value.value]), [['X-Key', ''], ['X-Old', '']]);
  assert.deepEqual(places(), ['Saved', 'Saved']);
  await p.type('sse'); // the same address
  assert.deepEqual(places(), ['Saved', 'Saved']);
  await p.set('hc-endpoint', 'https://b.example/mcp');
  assert.deepEqual(places(), ['Enter it again', 'Enter it again']);
  await p.set('hc-endpoint', remote.endpoint);
  await p.click('drop', p.root.querySelectorAll('.hc-pair')[1]);
  await p.save();
  const sent = p.sent()[0][2];
  assert.deepEqual([sent.id, sent.transport, sent.endpoint, sent.env, sent.enabled], ['mcp_server_scan', 'sse', remote.endpoint, { 'X-Key': '' }, false]);

  await p.click('edit', p.row('files'));
  assert.deepEqual(places(), ['Saved']);
  assert.equal(p.root.querySelector('#hc-args').value, '-y\n/my files');
  assert.equal(p.root.querySelector('#hc-timeout').value, '300');
  await p.set('hc-args', '-y\n/other');
  assert.deepEqual(places(), ['Enter it again']);
  await p.type('http');
  assert.deepEqual(places(), ['Enter it again']);
});

test('what is wrong with the form is said in the form, and nothing typed is lost', async () => {
  const p = await open([], { answer: { 'POST /api/hunt/connectors': new Error('Enter the command.') } });
  await p.click('add');
  await p.set('hc-name', 'files');
  await p.click('pair');
  p.pairs()[0][1].value = 'secret';
  await p.save();
  assert.equal(p.result(), 'Enter a name for every variable.');
  p.pairs()[0][0].value = 'A';
  await p.click('pair');
  p.pairs()[1][0].value = 'A';
  await p.save();
  assert.equal(p.result(), 'A is there twice.');
  assert.equal(p.sent().length, 0);
  await p.click('drop', p.root.querySelectorAll('.hc-pair')[1]);
  await p.save();
  assert.equal(p.result(), 'Enter the command.');
  assert.equal(p.root.querySelector('#hc-name').value, 'files');
  assert.equal(p.pairs()[0][1].value, 'secret');
});

test('a list that does not load can be asked for again', async () => {
  const answer = { 'GET /api/hunt/connectors': new Error('offline') };
  const p = await open([command], { answer });
  assert.match(p.root.textContent, /could not be loaded: offline/);
  delete answer['GET /api/hunt/connectors'];
  await p.click('retry');
  assert.ok(p.row('files'));
});

test('Settings holds the page in a section of its own', () => {
  const settings = read('pages/settings.js'), index = read('index.html');
  assert.match(settings, /data-tab="connectors">\$\{window\.HuntConnectorsPage\.html\(\)\}<\/div>/);
  assert.match(settings, /window\.HuntConnectorsPage\.load\(\);/);
  assert.ok(index.indexOf('/ui/pages/hunt-connectors.js') > 0 && index.indexOf('/ui/pages/hunt-connectors.js') < index.indexOf('/ui/pages/settings.js'));
});
