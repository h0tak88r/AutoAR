// What the tests of Assets and its tabs share: the page over a pretend server.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ui = path.resolve(__dirname, '../../internal/api/ui');
const read = (f) => fs.readFileSync(path.join(ui, f), 'utf8');
const EVIL = '"><img src=x onerror=alert(1)>';
const now = Math.floor(Date.now() / 1000);
const acme = { platform: 'h1', handle: 'acme', name: 'Acme Inc' };
const ROWS = {
  domains: { id: 1, domain: 'example.com', programs: [acme], subdomains: 638, live: 12, endpoints: 0, added: now - 7200 },
  ips: { ip: '192.0.2.7', net: '192.0.2.0/24', hosts: ['a.example.com'], hosts_total: 1, ports: [{ port: 22, service: 'ssh' }, { port: 9000, service: '' }], ports_total: 2, last_seen: now - 60 },
  subdomains: { id: 5, host: 'www.example.com', domain: 'example.com', live: true, url: 'https://www.example.com', status: 200, http_status: 301, https_status: 200, title: 'Sign in', tech: ['Nginx:1.28', 'HSTS'], record_type: 'CNAME', records: ['a.example.net'], ip: '192.0.2.7', programs: [acme], first_seen: now - 7200, last_seen: now - 60 },
  ports: { host: 'www.example.com', url: '', port: 22, service: 'ssh', ip: '192.0.2.7', first_seen: now - 7200, last_seen: now - 60 },
  js: { id: 4, url: 'https://www.example.com/static/js/main.3f2a1bc4.js', host: 'www.example.com', path: '/static/js/main.{id}.js', endpoints: 1204, source: 'scan', first_seen: now - 7200, last_seen: now - 60 },
  endpoints: { id: 9, method: 'post', url: 'https://api.example.com/v1/login', host: 'api.example.com', path: '/v1/login', params: [{ name: 'next', location: 'query' }], source: 'js', first_seen: now - 7200, last_seen: now - 60 },
};
const COUNTS = { programs: 1204, domains: 7436, ips: 14990, subdomains: 1231663, ports: 329908, endpoints: 801234, js: 13221, total: 2402156 };

// page opens the page over a pretend server and a pretend browser history. Its parts keep
// the HTML that is written into them, and a click needs its control to be in there.
// files: those that bring more tabs. api: what the server says at an address that starts
// so, a value or a function. me: who is signed in.
async function page({ at = '/assets', total = 1, rows = {}, counts = COUNTS, answers = {}, store = {}, tenant = false, files = [], api = {}, me = { role: 'admin' }, setup = () => {} } = {}) {
  const calls = [], toasts = [], went = [], asked = [], parts = {}, heard = {};
  const element = () => {
    const classes = new Set();
    const inner = {};
    return {
      on: {}, attrs: {}, dataset: {}, style: {}, children: Array.from({ length: 30 }, () => ({ scrollIntoView() {} })), hidden: false, disabled: false, innerHTML: '', textContent: '', value: '', selectionStart: 0,
      classList: { add: (c) => classes.add(c), remove: (c) => classes.delete(c), contains: (c) => classes.has(c), toggle: (c, on) => classes[on ? 'add' : 'delete'](c) },
      setAttribute(k, v) { this.attrs[k] = String(v); }, removeAttribute(k) { delete this.attrs[k]; },
      addEventListener(type, fn) { this.on[type] = fn; }, querySelector: (sel) => (inner[sel] ||= element()), querySelectorAll: () => [],
      setRangeText(text, from, to) { this.value = this.value.slice(0, from) + text + this.value.slice(to); this.selectionStart = from + text.length; },
      contains: () => false, replaceChildren(...nodes) { this.innerHTML = ''; this.nodes = nodes; },
      scrollIntoView() {}, scrollLeft: 0, scrollTop: 0, scrollTo(_, y) { this.scrollTop = y; }, focus() { this.focused = true; }, remove() { this.removed = true; },
    };
  };
  const part = (id) => (parts[id] ||= element());
  const visited = [at];
  const location = { get pathname() { return visited.at(-1).split('?')[0]; }, get search() { return visited.at(-1).split('?')[1] ? `?${visited.at(-1).split('?')[1]}` : ''; } };
  const states = [null];
  const history = {
    get state() { return states.at(-1); },
    pushState: (state, _, url) => { visited.push(url); states.push(state); },
    replaceState: (state, _, url) => { visited[visited.length - 1] = url; states[states.length - 1] = state; },
    back: () => { visited.pop(); states.pop(); },
  };
  const answer = async (key, found) => {
    const a = answers[key];
    if (typeof a === 'function') return a();
    if (a instanceof Error) throw a;
    return a || found;
  };
  const window = {
    addEventListener() {}, removeEventListener() {},
    API: '', state: { config: { tenant }, view: 'assets', _me: me }, timeAgo: () => '2h ago',
    apiFetch: async (url) => {
      calls.push(url);
      const own = Object.keys(api).find((start) => url.startsWith(start));
      if (own) return typeof api[own] === 'function' ? api[own](url) : structuredClone(api[own]);
      const p = new URLSearchParams(url.split('?')[1]);
      const tab = p.get('tab');
      return url.startsWith('/api/assets?') ? answer('list', { tab, total, page: 1, size: 50, items: total ? [rows[tab] || ROWS[tab]] : [] }) : answer('counts', counts);
    },
    apiPost: async (url, body) => { calls.push(`POST ${url} ${JSON.stringify(body)}`); return api[`POST ${url}`] ? api[`POST ${url}`](body) : answer('post', {}); },
    apiDelete: async (url) => { calls.push(`DELETE ${url}`); return answer('delete', {}); },
    buildAuthHeaders: async () => ({ Authorization: 'Bearer x' }),
    copyToClipboard: async (text) => { went.push(`copy ${await text}`); },
    navigateTo: (view, o) => went.push(`${view}${o ? ` ${JSON.stringify(o)}` : ''}`),
    showToast: (...a) => toasts.push(a.join(' | ')),
  };
  for (const name of ['promptRootPipeline', 'promptImportSubdomains', 'promptRetryCnames']) window[name] = () => went.push(name);
  window.openLaunchWizard = (type) => went.push(`openLaunchWizard ${type}`);
  const a = { click() { went.push(`file ${this.download}`); } };
  const ctx = vm.createContext({
    window, location, history, URLSearchParams, URL: Object.assign(function (...a) { return new URL(...a); }, { createObjectURL: (b) => b, revokeObjectURL() {} }), Response, console, setTimeout: (fn, ms) => setTimeout(fn, ms / 100), clearTimeout,
    document: {
      getElementById: part, addEventListener(type, fn) { (heard[type] ||= []).push(fn); }, removeEventListener(type, fn) { heard[type] = (heard[type] || []).filter((f) => f !== fn); },
      createElement: (tag) => (tag === 'a' ? a : element()), querySelector: () => null, contains: () => true, activeElement: null, body: { appendChild(el) { p.layers.push(el); } },
    },
    localStorage: { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = String(v); }, removeItem: (k) => { delete store[k]; } },
    fetch: async (url, o) => { calls.push(`${url} as ${o.headers.Authorization}`); return answer('export', { ok: true, text: async () => 'a.example.com\nb.example.com\n', blob: async () => 'blob' }); },
  });
  const run = (f) => vm.runInContext(read(`pages/${f}`), ctx, { filename: f });
  ['html-escape.js', 'ui-helpers.js'].forEach(run);
  Object.assign(window, { esc: window.HtmlEscapePage.esc, uiIcon: (name) => `<svg data-i="${name}"></svg>` });
  ['assets.js', ...files].forEach(run);
  Object.assign(window, {
    uiConfirm: async (text) => { asked.push(text); return p.confirm; }, uiPrompt: async (text) => { asked.push(text); return p.confirm ? 'corpus' : null; },
  });
  const rest = () => new Promise((r) => setTimeout(r, 12));
  const html = () => part('as-table').innerHTML;
  const written = () => ['as-tabs', 'as-table', 'as-menu', 'as-help', 'as-filter-menu'].map((id) => part(id).innerHTML).join('') + read('index.html').split('id="view-assets"')[1].split('/view-assets')[0];
  // press clicks what the selector would find; dataset and the rest are what the page reads from it.
  const press = async (sel, el, more) => {
    const e = { target: { closest: (s) => (s === sel ? el : null) }, preventDefault() { this.stopped = true; }, ...more };
    part('view-assets').on.click(e);
    await rest();
    return e;
  };
  const p = {
    layers: [], window, history, press, calls, toasts, went, asked, visited, store, html, part, rest, confirm: true, url: () => visited.at(-1),
    text: (id = 'as-table') => part(id).innerHTML.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim(),
    lists: () => calls.filter((c) => c.startsWith('/api/assets?')).map((c) => decodeURIComponent(c.split('?')[1])),
    act: (name) => { assert.ok(written().includes(`data-as="${name}"`), `no control ${name}`); return press('[data-as]', { dataset: { as: name } }); },
    tab: (name) => { assert.ok(written().includes(`data-as-tab="${name}"`), `no tab ${name}`); return press('[data-as-tab]', { dataset: { asTab: name } }); },
    // row clicks beside the links of a row; fire tells the document of an event.
    row: (n) => { assert.ok(html().includes(`data-as-row="${n}"`), `no row ${n}`); return press('[data-as-row]', { dataset: { asRow: n } }); },
    fire: (type, e) => (heard[type] || []).forEach((fn) => fn(e)),
    link: (href, more) => { assert.ok(html().includes(`href="${window.esc(href)}"`), `no link ${href} in ${html()}`); return press('a[href^="/assets?"]', { getAttribute: () => href }, more); },
    remove: (name) => { assert.ok(html().includes(`data-as-delete="${window.esc(name)}"`), `no button for ${name}`); return press('[data-as-delete]', { dataset: { asDelete: name } }); },
    turn: (id) => press('#as-prev, #as-next', { id }),
    example: (text) => { assert.ok(part('as-help').innerHTML.includes(`>${window.esc(text)}</button>`), `no example ${text}`); return press('[data-as-example]', { textContent: text }); },
    change: async (el) => { el.dataset ||= {}; part('view-assets').on.change({ target: el }); await rest(); return el; },
    // set makes a choice among the filters: a box to tick, a list or a field.
    set: (key, value, checked) => p.change({ dataset: { asFilter: key }, value, ...(checked !== undefined && { type: 'checkbox', checked }) }),
    sort: (by) => { assert.ok(html().includes(`data-as-sort="${by}"`), `no heading sorts by ${by}`); return press('[data-as-sort]', { dataset: { asSort: by } }); },
    // type writes a search and shows the suggestions; they are gone from the page once it is left.
    type: (text) => { const box = part('as-q'); box.value = text; box.selectionStart = text.length; box.on.input(); return p.text('as-hints'); },
    key: async (key, more) => { const e = { key, preventDefault() { this.stopped = true; }, ...more }; part('as-q').on.keydown(e); await rest(); return e; },
    menu: () => { part('as-actions').on.toggle(); return [...part('as-menu').innerHTML.matchAll(/data-as="(\w+)">([^<]+)/g)].map((m) => m[2]); },
  };
  setup(p, ctx);
  await window.loadAssetsPage();
  return p;
}

module.exports = { page, read, EVIL, now, acme, ROWS, COUNTS };
