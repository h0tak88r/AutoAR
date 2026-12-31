// Findings page: one table and one opened finding. Titles, notes, reports and
// comments come from scanned targets, hunts and platforms, so the tests feed
// hostile text everywhere and look for what became of it. They click the
// controls the page really writes, in the part of index.html it really has.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ui = path.resolve(__dirname, '../../internal/api/ui');
const read = (f) => fs.readFileSync(path.join(ui, f), 'utf8');
const shell = /<div class="view" id="view-findings">[\s\S]*?(?=<!-- \/view-findings -->)/.exec(read('index.html'))[0];

// Just enough DOM: elements from HTML, found by simple selectors, with events
// that travel up to the document.
const VOID = /^(input|br|hr|col|path|circle|polyline|line|rect|img)$/;
const plainText = (s) => s.replace(/&(lt|gt|quot|#39|#10|amp);/g, (_, n) => ({ lt: '<', gt: '>', quot: '"', '#39': "'", '#10': '\n', amp: '&' }[n]));
const camel = (s) => s.replace(/-(\w)/g, (_, c) => c.toUpperCase());
const fits = (e, sel) => [...sel.matchAll(/([a-z]\w*)|#([\w-]+)|\.([\w-]+)|\[([\w-]+)(?:="([^"]*)")?\]|:not\(\[([\w-]+)\]\)/gy)]
  .every(([, tag, id, cls, attr, value, not]) => (tag ? e.tag === tag : id ? e.attrs.id === id : cls ? e.classList.contains(cls)
    : attr ? attr in e.attrs && (value === undefined || e.attrs[attr] === value) : !(not in e.attrs)));

class El {
  constructor(tag, attrs = {}) {
    Object.assign(this, { tag, attrs, kids: [], parent: null, on: {}, style: {} });
    this.dataset = new Proxy({}, {
      get: (_, k) => Object.entries(attrs).find(([n]) => n.startsWith('data-') && camel(n.slice(5)) === k)?.[1],
      has: (_, k) => Object.keys(attrs).some((n) => n.startsWith('data-') && camel(n.slice(5)) === k),
      set: (_, k, v) => { attrs[`data-${k}`] = String(v); return true; },
    });
    const names = () => (attrs.class || '').split(/\s+/).filter(Boolean);
    this.classList = {
      contains: (c) => names().includes(c),
      toggle: (c, on = !names().includes(c)) => { attrs.class = [...names().filter((x) => x !== c), ...(on ? [c] : [])].join(' '); },
      remove: (c) => { attrs.class = names().filter((x) => x !== c).join(' '); },
    };
  }
  get id() { return this.attrs.id; }
  get className() { return this.attrs.class; }
  set className(v) { this.attrs.class = v; }
  get attributes() { return Object.entries(this.attrs).map(([name, value]) => ({ name, value })); }
  get textContent() { return this.kids.map((k) => (typeof k === 'string' ? k : k.textContent)).join(''); }
  set textContent(v) { this.kids = [String(v)]; }
  set innerHTML(html) {
    this.kids = [];
    let at = this;
    for (const [, end, tag, attrs, text] of String(html).replace(/<!--[\s\S]*?-->/g, '').matchAll(/<(\/?)([a-z][\w-]*)((?:[^>"]|"[^"]*")*)>|([^<]+|<)/gi)) {
      if (text !== undefined) at.kids.push(plainText(text));
      else if (end) at = at.parent;
      else {
        const e = at.add(new El(tag, Object.fromEntries([...attrs.matchAll(/([^\s="/]+)(?:="([^"]*)")?/g)].map(([, k, v = '']) => [k, plainText(v)]))));
        if (!VOID.test(tag)) at = e;
      }
    }
    assert.ok(at === this, `tags do not match up in: ${html}`);
  }
  get value() {
    if (this.set !== undefined) return this.set;
    if (this.tag === 'textarea') return this.textContent;
    if (this.tag !== 'select') return this.attrs.value || '';
    const all = this.querySelectorAll('option');
    const cur = all.find((o) => 'selected' in o.attrs) || all[0];
    return cur ? cur.attrs.value ?? cur.textContent : '';
  }
  set value(v) { this.set = String(v); }
  add(kid) { kid.parent = this; this.kids.push(kid); return kid; }
  appendChild(kid) { return this.add(kid); }
  replaceChildren(...kids) { this.kids = []; kids.forEach((k) => this.add(k)); }
  remove() { this.parent.kids = this.parent.kids.filter((k) => k !== this); this.parent = null; }
  get isConnected() { return !!this.closest('body'); }
  all() { return this.kids.filter((k) => typeof k !== 'string').flatMap((k) => [k, ...k.all()]); }
  matches(sel) {
    return sel.split(',').some((one) => {
      const parts = one.trim().split(/\s+/);
      if (!fits(this, parts.pop())) return false;
      let up = this.parent;
      while (parts.length && up) { if (fits(up, parts.at(-1))) parts.pop(); up = up.parent; }
      return !parts.length;
    });
  }
  querySelectorAll(sel) { return this.all().filter((e) => e.matches(sel)); }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  closest(sel) { return this.matches(sel) ? this : this.parent && this.parent.closest(sel); }
  contains(e) { return e === this || this.all().includes(e); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  addEventListener(type, fn) { (this.on[type] ||= []).push(fn); }
  removeEventListener(type, fn) { this.on[type] = this.on[type].filter((f) => f !== fn); }
  focus() { El.document.activeElement = this; }
  blur() { El.document.activeElement = null; }
  scrollIntoView() {}
  click() { El.clicked.push(this); }
  showModal() { this.open = true; }
  close() { this.open = false; [...(this.on.close || [])].forEach((fn) => fn()); }
}
for (const name of ['hidden', 'disabled', 'checked', 'open', 'inert']) {
  Object.defineProperty(El.prototype, name, { get() { return name in this.attrs; }, set(on) { if (on) this.attrs[name] = ''; else delete this.attrs[name]; } });
}

const settle = () => new Promise((r) => setTimeout(r, 2));
const FACETS = { total: 15, hunts: [{ id: 7, name: 'acme web', count: 4 }, { id: 8, name: '', count: 1 }], no_program: 2, programs: [{ platform: 'h1', program: 'acme', count: 3 }, { platform: 'ywh', program: 'acme shop', count: 1 }] };
const COUNTS = { bug_status: { pending: 9, confirmed: 1200 }, report_state: { none: 4, submitted: 7 } };
const FIRST = 'GET /api/findings?limit=50&offset=0&sort=-added&brief=1&counts=1&facets=1'; // the list as the page opens
const finding = (over = {}) => ({ id: 5, title: 'IDOR in orders', host: 'app.example.com', program: 'acme', platform: 'h1', severity: 'medium', status: 'discovered', bug_status: 'pending', report_state: 'none', first_seen: 1766361600, ...over });

// page opens the Findings page over a pretend server. answers replaces the
// answer of a call ("POST /api/findings/5/notify"); an Error is thrown.
async function page({ items = [finding()], at = '/findings', answers = {}, comments = [], files = [], collabs = {}, stored = {}, groups = [] } = {}) {
  const document = Object.assign(new El('document'), { getElementById: (id) => document.all().find((e) => e.attrs.id === id) || null, createElement: (tag) => new El(tag), activeElement: null });
  document.body = document.add(new El('body'));
  Object.assign(El, { document, clicked: [] });
  document.body.innerHTML = shell;
  const view = document.getElementById('view-findings');
  view.classList.toggle('active', true);

  const calls = [];
  const toasts = [];
  const went = [];
  const timers = [];
  const asked = [];
  const fetched = []; // the bytes of files that were asked for
  const blobs = new Map(); // blob addresses in use
  const watched = []; // previews that wait until they are seen
  const uploads = []; // files on their way
  const answer = (call, url, body) => {
    if (call in answers) return typeof answers[call] === 'function' ? answers[call](body) : answers[call];
    if (url.startsWith('/api/findings?')) return { findings: items, total: items.length, facets: FACETS, counts: COUNTS, collabs: 3 };
    if (url.startsWith('/api/findings/groups?')) return { groups, total: groups.length };
    if (url === '/api/findings/collabs') return collabs;
    const [, id, what] = /^\/api\/findings\/(\d+)(?:\/(\w+))?/.exec(url) || [];
    const f = items.find((x) => x.id === Number(id));
    if (id && !f) return new Error('finding not found');
    if (what === 'comments') return call.startsWith('GET') ? { comments } : {};
    if (what === 'files' && call.startsWith('GET')) return { files: [...files] };
    if (id && call.startsWith('PATCH')) return { finding: Object.assign(f, body) };
    return id && !what ? { finding: { ...f } } : {};
  };
  const api = (method) => async (url, body) => {
    const sent = body && JSON.parse(JSON.stringify(body));
    calls.push(sent ? [`${method} ${url}`, sent] : `${method} ${url}`);
    const a = answer(`${method} ${url}`, url, sent);
    if (a instanceof Error) throw a;
    return a;
  };
  const [pathname, search = ''] = at.split('?');
  const location = { origin: 'https://autoar.example.com', pathname, search: search && `?${search}` };
  const goTo = (url) => { [location.pathname, location.search] = [url.split('?')[0], url.includes('?') ? `?${url.split('?')[1]}` : '']; };
  const history = {
    state: null,
    pushState: (s, _, url) => { history.state = s; went.push(`push ${url}`); goTo(url); },
    replaceState: (s, _, url) => { history.state = s; went.push(`replace ${url}`); goTo(url); },
    back: () => { history.state = null; went.push('back'); goTo('/findings'); (window.on.popstate || []).forEach((fn) => fn()); return window.loadFindingsPage(); },
  };
  const window = Object.assign(new El('window'), {
    apiFetch: api('GET'), apiPost: api('POST'), apiPatch: api('PATCH'), apiDelete: api('DELETE'),
    showToast: (...a) => toasts.push(a.join(' | ')), copyToClipboard: async (t) => { went.push(`copy ${t}`); },
    navigateTo: (v) => { went.push(v); goTo('/findings'); return window.loadFindingsPage(); }, openScanResultsPage: (id) => went.push(`scan ${id}`),
    API: '', buildAuthHeaders: async () => ({ Authorization: 'Bearer test' }), fmtSize: (n) => `${n} B`, ApiClientPage: { handleAuthError: () => went.push('sign in') },
    HuntEnginePage: { open: (p) => went.push(`hunt ${p}`) },
    FindingsSubmissions: { render: (box) => { box.innerHTML = '<p>Submissions here</p>'; }, count: async () => 140 },
  });
  class FormData {
    constructor(form) { Object.assign(this, { form, parts: [] }); }
    append(name, value) { this.parts.push([name, value]); }
    getAll(name) { return this.form.querySelectorAll(`[name="${name}"]`).filter((e) => e.attrs.type !== 'checkbox' || e.checked).map((e) => e.value || (e.checked ? 'on' : '')); }
    get(name) { return this.getAll(name)[0]; }
  }
  // The answer to the bytes of a file is in answers too: a number is a status.
  const fetch = async (url, { headers, signal }) => {
    const [, id, query] = /^\/api\/findings\/5\/files\/(\d+)(.*)$/.exec(url);
    fetched.push(`${id}${query}`);
    assert.equal(headers.Authorization, 'Bearer test');
    const a = await (answers[`FETCH ${id}`] ?? 200);
    if (signal && signal.aborted) throw new Error('aborted');
    return { ok: a === 200, status: a, json: async () => { throw new Error('no JSON'); }, blob: async () => { await answers[`BLOB ${id}`]; return { id }; } };
  };
  let made = 0;
  const URL = { createObjectURL: (b) => { const url = `blob:${b.id}-${++made}`; blobs.set(url, b); return url; }, revokeObjectURL: (url) => assert.ok(blobs.delete(url), `${url} was released twice`) };
  class IntersectionObserver {
    constructor(fn) { this.fn = fn; }
    observe(e) { watched.push(e); }
    unobserve(e) { watched.splice(watched.indexOf(e), 1); }
  }
  let sight;
  class XMLHttpRequest {
    constructor() { Object.assign(this, { upload: {}, headers: {}, status: 0, response: null }); }
    open(...a) { this.call = a.join(' '); }
    setRequestHeader(k, v) { this.headers[k] = v; }
    send(form) { this.parts = form.parts; uploads.push(this); }
    sent(part) { this.upload.onprogress({ loaded: part * 200, total: 200 }); return settle(); }
    answer(status, response = null) { Object.assign(this, { status, response }); this.onloadend(); return settle(); }
  }
  const ctx = vm.createContext({ window, document, location, history, FormData, URLSearchParams, console, fetch, URL, AbortController, XMLHttpRequest,
    IntersectionObserver: class extends IntersectionObserver { constructor(fn) { super(fn); sight = this; } }, CSS: { escape: (v) => v, supports: () => true },
    localStorage: { getItem: (k) => stored[k] ?? null, setItem: (k, v) => { stored[k] = v; } }, setTimeout: (fn, ms) => timers.push({ fn, ms }), clearTimeout() {} });
  for (const f of ['html-escape.js', 'ui-helpers.js', 'findings.js']) vm.runInContext(read(`pages/${f}`), ctx, { filename: f });
  window.esc = window.esc || window.HtmlEscapePage.esc;
  Object.assign(window, { timeAgo: () => '2h ago', uiConfirm: async (q) => { asked.push(q); return p.confirm; }, uiPrompt: async (q, o) => { asked.push(`${q}: ${o.value}`); } });

  const fire = async (target, type, more = {}) => {
    const e = { type, target, preventDefault() { this.defaultPrevented = true; }, stopPropagation() { this.stopped = true; }, ...more };
    for (let el = target; el && !e.stopped; el = el.parent) for (const fn of el.on[type] || []) await fn(e);
    await settle();
    return e;
  };
  const $ = (sel) => { const e = document.querySelector(sel); assert.ok(e, `${sel} is on the page`); return e; };
  const p = {
    window, document, history, calls, toasts, went, timers, asked, stored, fetched, blobs, uploads, watched, files, $, fire, confirm: true, clicked: El.clicked,
    see: async (...list) => { sight.fn(list.map((target) => ({ target, isIntersecting: true }))); await settle(); },
    paste: (target, images, text = '') => fire(target, 'paste', { clipboardData: { files: images, getData: () => text } }),
    $$: (sel) => document.querySelectorAll(sel),
    text: (sel) => $(sel).textContent.replace(/\s+/g, ' ').trim(),
    click: (sel, more) => fire($(sel), 'click', more),
    pick: (sel, value) => { $(sel).value = value; return fire($(sel), 'change'); },
    type: async (sel, value) => { $(sel).value = value; await fire($(sel), 'input'); return fire($(sel), 'change'); },
    submit: () => fire($('.ff-dialog'), 'submit'),
    fill: (values) => { for (const [k, v] of Object.entries(values)) $(`.ff-dialog [name="${k}"]`).value = v; },
    sent: (start) => calls.filter((c) => (Array.isArray(c) ? c[0] : c).startsWith(start)),
    lists: () => calls.filter((c) => typeof c === 'string' && c.startsWith('GET /api/findings?')).map((c) => Object.fromEntries(new URLSearchParams(c.split('?')[1]))),
  };
  await window.loadFindingsPage();
  await settle();
  return p;
}
const TAGS = /^(div|span|dialog|progress|a|b|p|h1|h2|h3|h4|h5|h6|table|colgroup|col|thead|tbody|tr|th|td|button|select|option|optgroup|datalist|input|label|textarea|form|details|summary|aside|header|section|article|nav|svg|path|circle|polyline|line|rect|pre|code|strong|em|ul|ol|li|br|hr|blockquote)$/;
function inert({ document }) {
  for (const e of document.body.all()) {
    if (e.tag === 'img') assert.match(e.attrs.src, /^blob:[\d-]+$/, 'a picture came out of the text');
    else assert.match(e.tag, TAGS, 'an element came out of the text');
    for (const [k, v] of Object.entries(e.attrs)) {
      assert.doesNotMatch(k, /^on/i, `${k} came out of the text`);
      if (k === 'href') assert.match(v, /^(https?:\/\/|\/findings\/\d+$|\/scans\/[^"'<>\s]+$|\/hunts\/function\/(?:findings\/|tasks\/detail\/\?id=\d+)$)/);
      if (k === 'data-sev') assert.match(v, /^(critical|high|medium|low|info|)$/);
      if (k === 'data-status') assert.match(v, /^(pending|confirmed|false_positive|ignored|fixed)$/);
      if (k === 'data-report') assert.match(v, /^(none|ready|submitted|accepted|rejected|duplicate)$/);
    }
  }
}

const EVIL = '"><img src=x onerror=alert(1)><script>alert(2)</script>';
const HOSTILE = {
  ...finding(), bug_status: EVIL, report_state: EVIL, short: EVIL, module: EVIL, hunt_id: EVIL, hunt_name: EVIL, hunt_check: EVIL, title: EVIL, host: EVIL, program: EVIL, platform: EVIL, severity: EVIL, status: 'discovered', scan_id: EVIL, matched_at: EVIL,
  notes: `${EVIL} [x](javascript:alert(3)) <a href="javascript:alert(4)">y</a>`, evidence: JSON.stringify({ request: EVIL, response: EVIL }),
  writeup: {
    checked: true, verdict: EVIL, problem: EVIL, critical: [{ issue: EVIL, fix: `${EVIL}2`, by: 'operator' }], major: [{ issue: `[x](javascript:alert(6)) ${EVIL}`, by: EVIL }], minor: [{ issue: EVIL }],
    duplicates: { near: [{ ref: EVIL, title: EVIL, url: 'javascript:alert(7)', finding: EVIL, state: EVIL, why: EVIL }] },
  },
  report_ref: 'javascript:alert(5)', collab: { collaborators: [{ name: EVIL, split: 10 }], platform_status: EVIL }, ai: { verdict: EVIL, severity: EVIL },
};

test('hostile text stays text in the list, the opened finding, its report, comments, dialogs and Collabs', async () => {
  const p = await page({ items: [{ ...HOSTILE }], comments: [{ id: 1, author: EVIL, body: EVIL, created_at: 1 }], files: ['image/png', EVIL].map((type, i) => ({ id: i + 1, name: EVIL, type, size: 5, author: EVIL, created_at: 1 })), collabs: { total: 1, people: [{ name: EVIL, findings: 1 }], findings: [HOSTILE] },
    answers: { 'POST /api/findings/bulk-add': { total: 1, rows: [{ title: EVIL, host: EVIL }, { title: EVIL, error: EVIL }] } } });
  inert(p);
  assert.match(p.text('.fx-c-title a'), /<img src=x onerror=alert\(1\)>/);
  assert.match(p.text('.fx-short'), /<script>/);
  await p.click('[data-fx-edit="host"]');
  inert(p);
  assert.equal(p.$('[data-fx-cell="host"]').value, EVIL);
  await p.fire(p.$('[data-fx-cell="host"]'), 'keydown', { key: 'Escape' });
  await p.click('td.fx-c-added');
  inert(p);
  assert.match(p.text('#fx-report'), /\[x\]\(javascript:alert\(3\)\)/);
  assert.match(p.text('#fx-comments'), /<script>/);
  assert.equal(p.$$('.fx-file').length, 2);
  assert.equal(p.$$('#fx-ref-open a').length, 0);
  await p.click('[data-fx="edit"]');
  inert(p);
  await p.type('#fx-editor', `# ${EVIL}\n- ${EVIL}\n> ${EVIL}\n\n| ${EVIL} | b |\n|---|---|\n| ${EVIL} | c |\n\n\`\`\`${EVIL}\n${EVIL}\n\`\`\`\n![${EVIL}](https://example.com/${EVIL})\n[a](data:text/html,x)`);
  await p.click('[data-fx="save"]');
  assert.ok(p.$$('.fx-md table').length && p.$$('.fx-md li').length);
  assert.equal(p.$$('.fx-ready li').length, 4);
  inert(p);
  await p.click('[data-fx="share"]');
  inert(p);
  assert.equal(p.$('.fx-mate [name="name"]').value, EVIL);
  await p.click('.ff-dialog [data-close]');
  await p.click('[data-fx="bulk"]');
  p.fill({ text: '# x' });
  await p.submit();
  inert(p);
  await p.click('.ff-dialog [data-close]');
  await p.click('[data-fx-tab="collabs"]');
  assert.equal(p.$$('.fx-c-with .eg-tag').length, 1);
  inert(p);

  // The same in the filters, their tags and the lines of groups.
  const evil = { total: 1, programs: [{ platform: EVIL, program: EVIL }], hunts: [{ id: 7, name: EVIL }] };
  const g = await page({ at: `/findings?program=${encodeURIComponent(`h1|${EVIL}`)}&target=${encodeURIComponent(EVIL)}&finder=hunt:7&status=${encodeURIComponent(EVIL)}`,
    stored: { 'fx.look': JSON.stringify({ group: 'hunt', sort: EVIL, hidden: [EVIL], widths: { host: EVIL } }) },
    groups: [{ key: '7', name: EVIL, count: 1, severities: { high: 1, [EVIL]: 2 }, last: 1766361600 }], answers: { [FIRST]: { findings: [], total: 1, facets: evil } } });
  inert(g);
  assert.match(g.text('.fx-group-head b'), /<script>/);
  assert.equal(g.lists().at(-1).bug_status, undefined);
  await g.click('[data-fx-group="0"]');
  inert(g);
});

test('Status and Report are two pills with the words of the server, and the platform\'s own word is a hint', async () => {
  const p = await page({ items: [
    finding(),
    finding({ id: 6, bug_status: 'confirmed', report_state: 'accepted', collab: { platform_status: 'paid', bounty: 900, updated_by: 'platform' }, report_ref: 'https://hackerone.com/reports/1' }),
    finding({ id: 7, bug_status: 'false_positive', report_state: 'submitted', report_ref: 'YWH-PGM1-2' }),
    finding({ id: 8, bug_status: 'ignored', report_state: 'rejected' }), finding({ id: 9, bug_status: 'fixed', report_state: 'duplicate' }),
    finding({ id: 10, report_state: 'accepted', collab: { platform_status: 'triaged', updated_by: 'platform' } }),
    finding({ id: 11, report_state: 'accepted', collab: { platform_status: 'resolved' } }), // picked here
  ] });
  const words = (kind) => p.$$(`td.fx-c-${kind} .fx-pill`).map((e) => `${e.dataset[kind]} ${e.kids[0]}`);
  assert.deepEqual(words('status'), ['pending Pending', 'confirmed Confirmed', 'false_positive False positive', 'ignored Ignored', 'fixed Fixed', 'pending Pending', 'pending Pending']);
  assert.deepEqual(words('report'), ['none Not submitted', 'accepted Paid', 'submitted Submitted', 'rejected Rejected', 'duplicate Duplicate', 'accepted Triaged', 'accepted Accepted']);
  assert.deepEqual(p.$$('td.fx-c-report .fx-pill').map((e) => e.attrs.title), ['', 'The platform says: Paid', 'YWH-PGM1-2', '', '', 'The platform says: Triaged', 'The platform says: Resolved']);
  assert.deepEqual(p.$$('td.fx-c-report a').map((e) => [e.attrs.href, e.attrs.rel]), [['https://hackerone.com/reports/1', 'noopener noreferrer']]);
  assert.doesNotMatch(p.text('#view-findings'), /900|bounty|Reportable|Not reportable|\bNew\b/i);
});

test('a row shows its number, what was found, whether it is proven, who found it and its age', async () => {
  const p = await page({ items: [
    finding({ severity: 'low', ai: { severity: 'High' }, module: 'hunt', hunt_id: 7, hunt_name: 'acme web', hunt_check: 'verified', short: 'Reads any invoice', first_seen: Date.now() / 1000 - 7200 }),
    finding({ id: 6, severity: 'weird', platform: 'other', module: 'hunt', hunt_id: 8, hunt_check: 'not_verified', first_seen: 1700000000 }),
    finding({ id: 7, module: 'dns-takeover', scan_id: 'scan 1', hunt_check: 'verified' }),
    finding({ id: 8, module: 'platform-report' }), finding({ id: 9 }), finding({ id: 10, scan_id: 's2' }), finding({ id: 11, module: 'nuclei' }),
  ] });
  assert.deepEqual(p.$$('.fx-tbl .eg-th').map((e) => e.textContent.replace(/[↓↑]/, '')), ['', 'Severity', 'Finding', 'Host', 'Status', 'Report', 'Program', 'Found by', 'Shared with', '', 'Added']);
  assert.deepEqual(p.$$('.fx-c-severity .fx-pill').slice(0, 2).map((e) => `${e.dataset.sev} ${e.kids[0]}`), ['high High', ' Not set']);
  assert.equal(p.text('[data-fx-row="5"] .fx-c-title'), '#5IDOR in orders VerifiedReads any invoice');
  assert.deepEqual(p.$$('.fx-proof').map((e) => e.textContent), ['Verified', 'Not verified']);
  assert.equal(p.$('.fx-c-title a').attrs.title, 'IDOR in orders');
  assert.deepEqual(p.$$('td.fx-c-program').slice(0, 2).map((e) => e.textContent), ['h1 acme', 'acme']);
  assert.deepEqual(p.$$('td.fx-c-finder').map((e) => e.textContent), ['acme web', 'AutoAi run 8', 'Dns takeover', 'Report', 'Added by hand', 'Scan', 'Nuclei']);
  assert.deepEqual(p.$$('td.fx-c-finder a').map((e) => e.attrs.href), ['/hunts/function/tasks/detail/?id=7', '/hunts/function/tasks/detail/?id=8', '/scans/scan%201', '/scans/s2']);
  assert.equal(p.$('td.fx-c-added').textContent, '2h ago');
  assert.match(p.$$('td.fx-c-added')[1].textContent, /2023/);
  await p.click('[data-fx-hunt="7"]', { metaKey: true });
  assert.deepEqual(p.went, []); // the browser opens a new tab
  await p.click('[data-fx-hunt="7"]');
  await p.click('[data-fx-scan="s2"]');
  assert.deepEqual(p.went, ['hunt /function/tasks/detail/?id=7', 'scan s2']);
});

test('the page opens with all findings; Status and Report are filtered together, with counts and tags', async () => {
  const p = await page();
  assert.deepEqual(p.lists().at(-1), { limit: '50', offset: '0', sort: '-added', brief: '1', counts: '1', facets: '1' });
  assert.deepEqual(p.$$('#fx-status-menu label').map((e) => e.textContent.trim()), ['Pending 9', `Confirmed ${(1200).toLocaleString()}`, 'False positive 0', 'Ignored 0', 'Fixed 0']);
  assert.deepEqual(p.$$('#fx-report-menu label').map((e) => e.textContent.trim()), ['Not submitted 4', 'Ready to submit 0', 'Submitted 7', 'Accepted 0', 'Rejected 0', 'Duplicate 0']);
  const tick = async (kind, value, on = true) => { const e = p.$(`[data-fx-only="${kind}"][data-value="${value}"]`); e.checked = on; await p.fire(e, 'change'); };
  await tick('status', 'confirmed');
  await tick('report', 'none');
  await tick('status', 'pending');
  const { bug_status: status, report_state: report } = p.lists().at(-1);
  assert.deepEqual([status, report], ['confirmed,pending', 'none']);
  assert.deepEqual(p.$$('#fx-tags .tri-chip').map((e) => e.textContent.trim()), ['Status: Confirmed', 'Status: Pending', 'Report: Not submitted']);
  assert.equal(p.went.at(-1), 'replace /findings?status=confirmed,pending&report=none');
  assert.deepEqual(JSON.parse(p.stored['fx.filters']).status, ['confirmed', 'pending']);
  await p.click('[data-fx-untag="0"]');
  assert.equal(p.lists().at(-1).bug_status, 'pending');
  await tick('status', 'pending', false);
  assert.equal(p.lists().at(-1).bug_status, undefined);

  // The next visit starts with them, and an address counts more.
  const again = await page({ stored: p.stored });
  assert.deepEqual([again.lists().at(-1).report_state, again.went], ['none', ['replace /findings?report=none']]);
  const link = await page({ stored: p.stored, at: '/findings?status=pending,nope&severity=high&program=ywh|acme+shop&finder=hunt:7&q=two+words&scan=s1' });
  assert.deepEqual(link.lists().at(-1), { limit: '50', offset: '0', sort: '-added', q: 'two words', severity: 'high', platform: 'ywh', program: 'acme shop', bug_status: 'pending', finder: 'hunt:7', scan_id: 's1', brief: '1', counts: '1', facets: '1' });
  assert.deepEqual(link.$$('#fx-tags .tri-chip').map((e) => e.textContent.trim()), ['Severity: High', 'Status: Pending', 'Program: ywh acme shop', 'Found by: acme web', 'Scan s1']);
  await link.click('#fx-tags [data-fx="clear"]');
  assert.equal(link.went.at(-1), 'replace /findings');
  // Links with a label of before
  for (const [stage, want] of Object.entries({ not_reviewed: 'pending ', reportable: 'confirmed none,ready', reported: ' submitted,accepted,rejected,duplicate', not_reportable: 'false_positive,ignored,fixed ' })) {
    const { bug_status: b = '', report_state: r = '' } = (await page({ at: `/findings?stage=${stage}` })).lists().at(-1);
    assert.equal(`${b} ${r}`, want);
  }
});

test('Submissions and Collabs are two links, and lead back to the list', async () => {
  const p = await page();
  assert.deepEqual(p.$$('[data-fx-tab]').map((e) => e.textContent), ['Submissions 140', 'Collabs 3']);
  await p.click('[data-fx-tab="submissions"]');
  assert.match(p.text('#fx-results'), /Submissions here/);
  assert.ok(p.$('#fx-bar').hidden && p.$('#fx-filters').hidden && p.$('#fx-pager').hidden);
  assert.equal(p.went.at(-1), 'replace /findings?view=submissions');
  await p.click('[data-fx-tab=""]');
  assert.equal(p.$$('.fx-list').length, 1);
  assert.equal(p.went.at(-1), 'replace /findings');
});

test('grouped, each group is one line and opens as the same table with its own pages', async () => {
  const items = Array.from({ length: 50 }, (_, i) => finding({ id: i + 1 }));
  const groups = [{ key: '7', name: 'acme web', count: 120, severities: { high: 100, low: 20 }, last: Date.now() / 1000 - 7200 }, { key: '', name: '', count: 1, severities: {}, last: 0 }];
  const one = { findings: items, total: 120, facets: FACETS };
  const p = await page({ groups, answers: { 'GET /api/findings?limit=50&offset=0&sort=-added&brief=1&group_by=hunt&group=7': one, 'GET /api/findings?limit=50&offset=50&sort=-added&brief=1&group_by=hunt&group=7': one } });
  await p.pick('#fx-group', 'hunt');
  assert.ok(p.sent('GET /api/findings/groups?limit=50&offset=0&sort=-added&by=hunt').length);
  assert.match(p.text('[data-fx-group="0"]'), /acme web ?120 100 High ?20 Low ?2h ago/);
  assert.match(p.text('[data-fx-group="1"]'), /Not from an AutoAi run ?1/);
  assert.equal(p.$$('.fx-list').length, 0);
  assert.match(p.text('#fx-pager'), /^1–2 of 2 groups/);
  await p.click('[data-fx-group="0"]');
  assert.equal(p.$('[data-fx-group="0"]').attrs['aria-expanded'], 'true');
  assert.equal(p.$$('[data-fx-row]').length, 50);
  await p.click('[data-fx-page="2"][data-fx-of="0"]');
  assert.equal(p.lists().at(-1).offset, '50');
  // Its rows change and are picked like any other.
  await p.pick('[data-fx-row="3"] [data-fx-set="status"]', 'confirmed');
  assert.deepEqual(p.sent('PATCH'), [['PATCH /api/findings/3', { bug_status: 'confirmed' }]]);
  const all = p.$('[data-fx-check="all"]');
  all.checked = true;
  await p.fire(all, 'change');
  assert.match(p.text('#fx-picked'), /^50 selected/);
  await p.click('[data-fx="unpick"]');
  await p.click('[data-fx-group="0"]');
  assert.equal(p.$$('[data-fx-row]').length, 0);
  assert.equal((await page({ stored: p.stored, groups })).$$('.fx-group').length, 2);
});

test('columns are hidden, shown and drawn wider, and stay that way in this browser', async () => {
  const p = await page();
  const heads = () => p.$$('.fx-list .eg-th').map((e) => e.textContent.replace(/[↓↑]/, '')).filter(Boolean);
  const tick = async (key, on) => { const e = p.$(`[data-fx-column="${key}"]`); e.checked = on; await p.fire(e, 'change'); };
  await tick('program', false);
  await tick('host', false);
  await tick('host', true);
  assert.deepEqual(heads(), ['Severity', 'Finding', 'Host', 'Status', 'Report', 'Found by', 'Shared with', 'Added']);
  assert.equal(p.$$('.fx-list tbody tr')[0].kids.filter((k) => k.tag).length, 10);
  const drag = async (key, by) => {
    p.$(`th.fx-c-${key}`).offsetWidth = 200;
    await p.fire(p.$(`[data-fx-grip="${key}"]`), 'pointerdown', { clientX: 500 });
    await p.fire(p.document.body, 'pointermove', { clientX: 500 + by });
    await p.fire(p.document.body, 'pointerup');
    await p.fire(p.document.body, 'pointermove', { clientX: 900 });
  };
  await drag('host', 60);
  await drag('added', -190);
  assert.equal(p.$('[data-fx-col="host"]').style.width, '260px');
  await drag('title', 100);
  assert.deepEqual(JSON.parse(p.stored['fx.look']), { sort: '-added', group: '', hidden: ['program'], widths: { host: 260, added: 60, title: 300 } });
  const again = await page({ stored: p.stored });
  assert.equal(again.$('[data-fx-col="host"]').attrs.style, 'width:260px');
  assert.equal(again.$$('[data-fx-col="program"]').length, 0);
  await again.click('[data-fx="reset-columns"]');
  assert.equal(again.$$('[data-fx-col="program"]').length, 1);
  assert.deepEqual(JSON.parse(again.stored['fx.look']).widths, {});
});

test('Host and Program are typed in their cell: Enter or leaving saves, Escape puts it back', async () => {
  const p = await page({ items: [finding(), finding({ id: 6, host: '' })] });
  const cell = (key, id = 5) => p.$(`[data-fx-cell="${key}"][data-id="${id}"]`);
  const type = async (key, value, id = 5) => { await p.click(`[data-fx-edit="${key}"][data-id="${id}"]`); cell(key, id).value = value; };
  await type('host', 'https://shop.example.com/a');
  await p.fire(cell('host'), 'keydown', { key: 'Enter' });
  await type('program', 'ywh New One');
  await p.fire(cell('program'), 'focusout');
  await type('host', 'new.example.com', 6);
  await p.fire(cell('host', 6), 'keydown', { key: 'Escape' });
  await type('host', ' ', 6);
  await p.fire(cell('host', 6), 'focusout');
  assert.deepEqual(p.sent('PATCH'), [['PATCH /api/findings/5', { host: 'shop.example.com' }], ['PATCH /api/findings/5', { platform: 'ywh', program: 'New One' }]]);
  assert.deepEqual(p.$$('td.fx-c-host').map((e) => e.textContent), ['shop.example.com', '']);
  assert.equal(p.$('td.fx-c-program').textContent, 'ywh New One');
  assert.deepEqual(p.went, []); // the panel stays closed

  // A list that arrives meanwhile leaves the box alone, and a refusal puts the text back.
  const no = await page({ answers: { 'PATCH /api/findings/5': new Error('host is too long') } });
  await no.click('[data-fx-edit="host"]');
  const input = no.$('[data-fx-cell="host"]');
  input.value = 'x.example.com';
  await no.window.loadFindingsPage();
  await settle();
  assert.equal(no.$('[data-fx-cell="host"]'), input);
  await no.fire(input, 'focusout');
  assert.equal(no.toasts.at(-1), 'error | Not saved | host is too long');
  assert.equal(no.$('td.fx-c-host').textContent, 'app.example.com');
});

test('the report link, the program\'s page, collaborators and comments are in the row', async () => {
  const shared = { collaborators: [{ name: 'mia', split: 40 }, { name: 'noor', split: 0 }] };
  const p = await page({ items: [
    finding({ program_url: 'https://hackerone.com/acme' }),
    finding({ id: 6, program: '', report_ref: 'https://hackerone.com/reports/1', report_state: 'submitted', collab: shared, comments: 3, program_url: 'javascript:alert(1)' }),
  ] });
  assert.deepEqual(p.$$('td.fx-c-program a').map((e) => e.attrs.href), ['https://hackerone.com/acme']);
  assert.deepEqual(p.$$('td.fx-c-report a').map((e) => e.attrs.href), ['https://hackerone.com/reports/1']);
  assert.deepEqual(p.$$('td.fx-c-mates').map((e) => e.textContent), ['', 'mia, noor']);
  assert.deepEqual(p.$$('td.fx-c-mates button').map((e) => e.attrs['aria-label']), ['Add a collaborator', 'Shared with mia 40%, noor']);
  assert.deepEqual(p.$$('td.fx-c-comments button').map((e) => `${e.textContent}|${e.attrs['aria-label']}`), ['|Write a comment', '3|3 comments']);
  assert.equal(p.$$('[data-fx-sort="mates"]').length + p.$$('[data-fx-sort="comments"]').length, 0); // the server does not sort by them

  // The link is typed in the cell of the report, and its pill comes back.
  await p.click('[data-fx-edit="report_ref"][data-id="5"]');
  const box = p.$('[data-fx-cell="report_ref"]');
  assert.equal(box.attrs['aria-label'], 'Report link');
  box.value = ' https://hackerone.com/reports/2 ';
  await p.fire(box, 'keydown', { key: 'Enter' });
  assert.deepEqual(p.sent('PATCH'), [['PATCH /api/findings/5', { report_ref: 'https://hackerone.com/reports/2' }]]);
  assert.deepEqual(p.$$('td.fx-c-report a').map((e) => e.attrs.href), ['https://hackerone.com/reports/2', 'https://hackerone.com/reports/1']);
  assert.equal(p.$$('td.fx-c-report .fx-pill').length, 2);

  // A collaborator is added without opening the finding.
  await p.click('[data-fx-share="6"]');
  assert.deepEqual(p.$$('.fx-mate [name="name"]').map((e) => e.attrs.value), ['mia', 'noor', '']);
  p.$$('.fx-mate [name="name"]')[2].value = 'ali';
  p.$$('.fx-mate [name="split"]')[2].value = '5';
  await p.submit();
  assert.deepEqual(p.sent('POST /api/findings/6/collab')[0][1].collaborators.at(-1), { name: 'ali', split: 5 });
  assert.deepEqual(p.went, []);

  await p.click('[data-fx-comments="6"]');
  assert.deepEqual(p.went, ['push /findings/6']);
  assert.equal(p.document.activeElement.id, 'fx-comment');
});

test('search, severity, program, sorting, pages and page size reach the server and start at page one', async () => {
  const p = await page({ items: Array.from({ length: 60 }, (_, i) => finding({ id: i + 1 })) });
  await p.type('#fx-search', ' two words ');
  assert.equal(p.timers.at(-1).ms, 250);
  await p.timers.at(-1).fn();
  assert.equal(p.lists().at(-1).q, 'two words');
  await p.click('[data-fx-severity="high"]');
  await p.pick('#fx-program', 'ywh|acme shop');
  assert.deepEqual(p.$$('#fx-finder option').map((e) => `${e.attrs.value}=${e.textContent}`), ['=Found by anyone', 'hunts=AutoAi', 'hunt:7=acme web', 'hunt:8=AutoAi run 8', 'scans=Scans', 'reports=Reports', 'manual=Added by hand']);
  await p.pick('#fx-finder', 'hunt:7');
  assert.equal(p.lists().at(-1).finder, 'hunt:7');
  const { q, severity, platform, program } = p.lists().at(-1);
  assert.deepEqual([q, severity, platform, program], ['two words', 'high', 'ywh', 'acme shop']);
  await p.pick('#fx-program', '__none__');
  assert.deepEqual([p.lists().at(-1).program, p.lists().at(-1).platform], ['__none__', undefined]);
  for (const [key, want] of [['severity', '-severity'], ['severity', 'severity'], ['title', 'title'], ['title', '-title'], ['finder', 'finder'], ['added', '-added']]) {
    await p.click(`[data-fx-sort="${key}"]`);
    assert.equal(p.lists().at(-1).sort, want);
  }
  assert.equal(p.$('th.fx-c-added').attrs['aria-sort'], 'descending');
  await p.click('[data-fx-page="2"]');
  assert.equal(p.lists().at(-1).offset, '50');
  await p.pick('[data-fx-size]', '100');
  assert.deepEqual([p.lists().at(-1).limit, p.lists().at(-1).offset, p.stored['fx.pageSize']], ['100', '0', '100']);
});

test('empty, filtered empty and failed lists say so in one sentence', async () => {
  const none = { findings: [], total: 0, facets: { total: 0 } };
  assert.match((await page({ answers: { [FIRST]: none } })).text('#fx-results'), /^No findings yet\./);
  const p = await page({ answers: { [FIRST]: new Error('database is locked'), [FIRST.replace('&brief', '&severity=low&brief')]: { ...none, facets: FACETS } } });
  assert.equal(p.text('#fx-results'), 'The findings could not be loaded: database is locked. Try again');
  await p.click('[data-fx-severity="low"]');
  assert.equal(p.text('#fx-results'), 'No finding matches. Clear filters');
  await p.click('[data-fx="clear"]');
  assert.equal(p.$('[data-fx-severity=""]').attrs['aria-pressed'], 'true');
});

test('a severity, status or report picked on a pill is saved, and a refusal is said in plain words', async () => {
  const p = await page({ items: [finding(), finding({ id: 6 })] });
  await p.pick('[data-fx-row="5"] [data-fx-set="severity"]', 'low');
  await p.pick('[data-fx-row="5"] [data-fx-set="report"]', 'submitted');
  await p.pick('[data-fx-row="5"] [data-fx-set="status"]', 'fixed');
  assert.deepEqual(p.sent('PATCH').map((c) => c[1]), [{ severity: 'low' }, { report_state: 'submitted' }, { bug_status: 'fixed' }]);
  assert.equal(p.$('[data-fx-row="5"] .fx-c-severity .fx-pill').dataset.sev, 'low');
  assert.equal(p.$('[data-fx-row="5"] .fx-c-report .fx-pill').dataset.report, 'submitted');
  assert.equal(p.$('[data-fx-row="5"] .fx-c-status .fx-pill').dataset.status, 'fixed');
  assert.equal(p.lists().length, 4); // the filters count anew after each

  const no = await page({ answers: { 'PATCH /api/findings/5': new Error('PoC required: high severity needs evidence') } });
  await no.pick('[data-fx-set="status"]', 'confirmed');
  assert.equal(no.toasts.at(-1), 'error | Not changed | Confirmed, High and Critical need proof: write what you found in the report and save it.');
  assert.equal(no.$('[data-fx-set="status"]').value, 'pending');
});

// slowly is an answer that comes when the test says so.
const slowly = () => { const waiting = []; return { waiting, answer: (body) => new Promise((go) => waiting.push((a) => { go(a || { finding: finding(body) }); return settle(); })) }; };

test('two quick changes go out one after the other, and what is typed meanwhile stays', async () => {
  const { waiting, answer } = slowly();
  const p = await page({ at: '/findings/5', answers: { 'PATCH /api/findings/5': answer } });
  await p.pick('#fx-p-status select', 'ignored');
  await p.pick('#fx-p-status select', 'fixed');
  assert.equal(p.sent('PATCH').length, 1);
  await waiting[0]();
  await waiting[1]();
  assert.deepEqual(p.sent('PATCH').map((c) => c[1].bug_status), ['ignored', 'fixed']);
  assert.equal(p.$('#fx-p-status .fx-pill').dataset.status, 'fixed');
  await p.type('#fx-title', 'One');
  p.$('#fx-title').value = 'One and two';
  await waiting[2]();
  assert.equal(p.$('#fx-title').value, 'One and two');
  await p.click('[data-fx="edit"]');
  await p.type('#fx-editor', 'first');
  await p.click('[data-fx="save"]');
  await p.type('#fx-editor', 'first second');
  await waiting[3]();
  assert.equal(p.$('#fx-editor').value, 'first second');
});

test('a list asked for before a change does not bring the old value back', async () => {
  const { waiting, answer } = slowly();
  const rows = (severity) => ({ findings: [finding({ severity })], total: 1, facets: FACETS });
  const answers = { [FIRST]: rows('low') };
  const p = await page({ answers });
  answers[FIRST] = answer;
  await p.click('[data-fx-severity=""]');
  await p.pick('[data-fx-set="severity"]', 'info');
  await waiting[0](rows('low'));
  assert.equal(p.$('.fx-c-severity .fx-pill').dataset.sev, 'info');
  await waiting[1](rows('info'));
  assert.equal(p.$('.fx-c-severity .fx-pill').dataset.sev, 'info');
});

test('an answer that comes late leaves alone what is open by then', async () => {
  const { waiting, answer } = slowly();
  const p = await page({ at: '/findings/5', items: [finding(), finding({ id: 6 })], comments: [{ id: 1, body: 'x' }],
    answers: { 'POST /api/findings/5/report': answer, 'PATCH /api/findings/6': answer, 'POST /api/findings/bulk-delete': answer } });
  const open = async (id) => { await p.window.FindingsPage.openDetail(id); await settle(); };
  await p.click('[data-fx="write"]');
  await open(6);
  await p.click('[data-fx="edit"]');
  const editor = p.$('#fx-editor');
  await waiting[0]({ writeup: { state: 'queued', ask: 'write' } });
  assert.equal(p.$('#fx-editor'), editor);
  await p.type('#fx-editor', 'mine');
  await p.click('[data-fx="save"]');
  await open(5);
  await waiting[1]({ finding: finding({ id: 6, report_md: 'mine' }) });
  await open(6);
  assert.equal(p.$$('#fx-editor').length, 0);
  await p.click('[data-fx="delete"]');
  await open(5);
  await waiting[2]({});
  assert.equal(p.$$('#fx-panel').length, 1);
  // Back while the question is open
  p.window.uiConfirm = async () => { await p.click('.tk-backdrop'); return true; };
  await p.click('[data-fx-uncomment]');
  assert.deepEqual(p.sent('DELETE'), ['DELETE /api/findings/5/comments/1']);
  assert.deepEqual(p.toasts, []);
});

test('selected rows: one bar to set their status or delete them, after a question', async () => {
  const p = await page({ items: [finding(), finding({ id: 6 }), finding({ id: 7 })] });
  const tick = async (sel, on = true) => { p.$(sel).checked = on; await p.fire(p.$(sel), 'change'); };
  await tick('[data-fx-check="5"]');
  await tick('[data-fx-check="7"]');
  assert.match(p.text('#fx-picked'), /^2 selected/);
  assert.ok(p.$('#fx-bar').hidden);
  await p.pick('[data-fx-bulk="report"]', 'submitted');
  assert.deepEqual(p.sent('PATCH'), [5, 7].map((id) => [`PATCH /api/findings/${id}`, { report_state: 'submitted' }]));
  assert.equal(p.toasts.at(-1), 'success | Report of 2 findings: Submitted');
  await tick('[data-fx-check="6"]');
  await p.pick('[data-fx-bulk="status"]', 'false_positive');
  assert.deepEqual(p.sent('PATCH').at(-1), ['PATCH /api/findings/6', { bug_status: 'false_positive' }]);
  assert.ok(p.$('#fx-picked').hidden);
  await tick('[data-fx-check="all"]');
  p.confirm = false;
  await p.click('[data-fx="delete-picked"]');
  assert.match(p.asked.at(-1), /^Delete 3 findings\?/);
  assert.equal(p.sent('POST /api/findings/bulk-delete').length, 0);
  p.confirm = true;
  await p.click('[data-fx="delete-picked"]');
  assert.deepEqual(p.sent('POST /api/findings/bulk-delete')[0][1], { ids: [5, 6, 7] });
});

test('a click opens a finding with an address of its own; Escape, the backdrop and Back close it', async () => {
  const p = await page();
  await p.click('[data-fx-row="5"] .fx-c-check label');
  await p.click('[data-fx-open="5"]', { metaKey: true });
  assert.deepEqual(p.went, []);
  await p.click('[data-fx-row="5"] td.fx-c-added');
  assert.deepEqual(p.went, ['push /findings/5']);
  assert.ok(p.$('#fx-root').inert);
  assert.equal(p.$('#fx-title').value, 'IDOR in orders');
  await p.fire(p.$('#fx-panel'), 'keydown', { key: 'Escape' });
  assert.equal(p.went.at(-1), 'back');
  assert.equal(p.$$('#fx-panel').length, 0);
  assert.equal(p.$('#fx-root').inert, false);
  await p.window.FindingsPage.openDetail('5');
  await settle();
  await p.click('.tk-backdrop');
  assert.equal(p.$$('#fx-panel').length, 0);

  const direct = await page({ at: '/findings/5' });
  assert.equal(direct.$$('#fx-panel').length, 1);
  await direct.click('.tk-icon-btn[data-fx="close"]');
  assert.deepEqual(direct.went, ['replace /findings']);
});

test('old links, notifications, programs and coverage still lead here', async () => {
  for (const at of ['/findings?id=5', '/ui/findings/5', '/findings/5/']) assert.deepEqual((await page({ at })).went, ['replace /findings/5'], at);
  assert.deepEqual((await page({ at: '/triage' })).went, ['replace /findings']);
  for (const at of ['/findings', '/findings/5']) assert.deepEqual((await page({ at })).went, [], at);
  const key = await page({ at: '/findings?id=abc%20def', answers: { 'GET /api/findings?limit=1&fkey=abc%20def': { findings: [finding()] } } });
  assert.deepEqual(key.went, ['replace /findings', 'push /findings/5']);
  const subs = await page({ at: '/findings?view=submissions' });
  assert.match(subs.text('#fx-results'), /Submissions here/);
  assert.equal(subs.text('[data-fx-tab="collabs"]'), 'Collabs'); // not "0" before it is known
  const gone = await page({ at: '/findings/99' });
  assert.equal(gone.toasts.at(-1), 'error | Finding not opened | finding not found');
  // A private finding is the same to a member as one that is gone.
  const hidden = await page({ at: '/findings/5', answers: { 'GET /api/findings/5': Object.assign(new Error('finding not found'), { status: 404 }) } });
  assert.equal(hidden.toasts.at(-1), 'error | Finding not opened | It does not exist any more, or only admins can see it.');
  // The address stays under the sign-in page, which leads back to it.
  const out = await page({ at: '/findings/5', answers: { 'GET /api/findings/5': new Error('Session expired. Sign in again.') } });
  assert.deepEqual([out.went, out.toasts], [[], []]);
  assert.deepEqual(gone.went, ['replace /findings']);
  const deleted = await page({ answers: { 'GET /api/findings/5': new Error('finding not found') } });
  await deleted.click('[data-fx-row="5"]');
  assert.equal(deleted.lists().length, 2); // the list is loaded again, without it
  const p = await page();
  await p.window.FindingsPage.focusProgram('ywh', 'acme shop');
  await settle();
  assert.deepEqual([p.lists().at(-1).platform, p.lists().at(-1).program, p.went.at(-1)], ['ywh', 'acme shop', 'replace /findings?program=ywh%7Cacme+shop']);
  await p.window.FindingsPage.focusTarget('example.com');
  await settle();
  assert.deepEqual([p.lists().at(-1).target, p.lists().at(-1).program], ['example.com', undefined]);
  assert.equal(p.text('#fx-tags'), 'example.com');
  await p.click('[data-fx-untag="0"]');
  assert.equal(p.lists().at(-1).target, undefined);
});

test('title, program, host and report link are edited in place', async () => {
  const p = await page({ at: '/findings/5' });
  await p.type('#fx-title', '  Better \n title ');
  await p.type('[data-fx-field="host"]', 'https://shop.example.com/a?b#c');
  await p.type('[data-fx-field="program"]', 'YesWeHack New One');
  await p.type('[data-fx-field="program"]', 'H1 ACME');
  await p.type('[data-fx-field="program"]', 'unknown');
  await p.type('[data-fx-field="report_ref"]', 'https://hackerone.com/reports/7');
  assert.deepEqual(p.sent('PATCH').map((c) => c[1]), [{ title: 'Better title' }, { host: 'shop.example.com' }, { platform: 'ywh', program: 'New One' },
    { platform: 'h1', program: 'acme' }, { platform: 'h1', program: 'unknown' }, { report_ref: 'https://hackerone.com/reports/7' }]);
  assert.equal(p.$('#fx-ref-open a').attrs.href, 'https://hackerone.com/reports/7');
  assert.equal(p.text('#fx-saved'), 'Saved');
  assert.match(p.text('.fx-tbl'), /Better title/);
  await p.type('#fx-title', ' ');
  assert.equal(p.$('#fx-title').value, 'Better title');
  p.$('#fx-title').value = 'half';
  await p.fire(p.$('#fx-title'), 'keydown', { key: 'Escape' });
  assert.equal(p.$('#fx-title').value, 'Better title');
  assert.equal(p.$$('#fx-panel').length, 1);
  assert.equal(p.sent('PATCH').length, 6);

  const no = await page({ at: '/findings/5', answers: { 'PATCH /api/findings/5': new Error('report link must be an http(s) URL') } });
  await no.type('[data-fx-field="report_ref"]', 'javascript:alert(1)');
  assert.equal(no.$('[data-fx-field="report_ref"]').value, '');
  assert.equal(no.toasts.at(-1), 'error | Not saved | report link must be an http(s) URL');
});

test('a finding without a report shows what was found, and never a platform record or an amount', async () => {
  const shows = async (f) => (await page({ at: '/findings/5', items: [finding(f)] })).text('#fx-report');
  assert.equal(await shows({}), 'ReportEditWrite report Nothing is written down yet.');
  assert.equal(await shows({ matched_at: 'https://a.example/x', notes: 'Seen by hand', evidence: 'The second account was read' }), 'ReportEditWrite report https://a.example/xSeen by handThe second account was read');
  assert.equal(await shows({ evidence: '{"scan_id":"s1","description":"What it is","request":"GET /a","response":"200 OK","matcher":"status"}' }), 'ReportEditWrite report What it isRequestGET /aResponse200 OK');
  // What an agent noted beside the request is proof too.
  assert.match(await shows({ evidence: '{"note":"Two accounts","request":"GET /b","saw":"internal banner"}' }), /Two accounts.*"saw": "internal banner".*RequestGET \/b$/s);
  assert.equal(await shows({ evidence: '{"note":"By an agent","curl":"curl -s x"}' }), 'ReportEditWrite report By an agentRequestcurl -s x');
  assert.match(await shows({ evidence: '{"matched":true}' }), /"matched": true/);
  assert.equal(await shows({ module: 'platform-report', status: 'submitted', notes: 'Platform state: triaged · Bounty: 1500.00 USD · Program: Acme', evidence: '{"bounty_total":1500}' }), 'ReportEdit Platform state: triaged · Program: Acme');
});

test('Edit, Save and Cancel; the first text a person writes is also the proof', async () => {
  const p = await page({ at: '/findings/5', items: [finding({ notes: 'Seen by hand' })] });
  await p.click('[data-fx="edit"]');
  assert.equal(p.$('#fx-editor').value, 'Seen by hand');
  await p.type('#fx-editor', 'draft');
  await p.click('[data-fx="cancel"]');
  assert.equal(p.sent('PATCH').length, 0);
  await p.click('[data-fx="edit"]');
  await p.type('#fx-editor', 'kept while the panel is closed');
  await p.fire(p.$('#fx-editor'), 'keydown', { key: 'Escape' });
  await p.click('[data-fx-open="5"]');
  assert.equal(p.$('#fx-editor').value, 'kept while the panel is closed');
  await p.type('#fx-editor', '## Summary\nIt works.');
  await p.click('[data-fx="save"]');
  assert.deepEqual(p.sent('PATCH')[0][1], { report_md: '## Summary\nIt works.', evidence: '## Summary\nIt works.' });
  assert.equal(p.text('.fx-md h5'), 'Summary');
  await p.click('[data-fx="copy"]');
  assert.equal(p.went.at(-1), 'copy ## Summary\nIt works.');
  await p.click('[data-fx="edit"]');
  await p.type('#fx-editor', 'shorter');
  await p.click('[data-fx="save"]');
  assert.deepEqual(p.sent('PATCH')[1][1], { report_md: 'shorter' });
});

test('Write report asks the server and shows the text when it is there', async () => {
  const f = finding({ notes: 'Seen by hand' });
  const queued = () => { f.writeup = { state: 'queued', ask: 'write' }; return { writeup: f.writeup }; };
  const p = await page({ at: '/findings/5', items: [f], answers: { 'POST /api/findings/5/report': queued } });
  const looks = () => p.timers.filter((t) => t.ms === 4000);
  assert.equal(looks().length, 0);
  await p.click('[data-fx="write"]');
  assert.deepEqual(p.sent('POST'), [['POST /api/findings/5/report', { action: 'write' }]]);
  assert.equal(p.text('#fx-report'), 'ReportEditWriting the report… Seen by hand');
  await looks().at(-1).fn(); // not done yet: it looks again later
  assert.equal(looks().length, 2);
  Object.assign(f, { title: 'IDOR in GET /orders lets a buyer read all orders', report_md: '# Written', report_state: 'ready', writeup: { ready: true, checked: true, verdict: 'READY TO SUBMIT' } });
  await looks().at(-1).fn();
  assert.equal(looks().length, 2);
  assert.equal(p.text('.fx-md h4'), 'Written');
  assert.equal(p.text('.fx-ready summary'), 'Ready to submit');
  assert.equal(p.$('#fx-title').value, f.title);
  assert.equal(p.$('#fx-p-report .fx-pill').dataset.report, 'ready');
  assert.deepEqual(p.$$('#fx-p-report option').map((e) => e.textContent), ['Ready to submit', 'Submitted', 'Accepted', 'Rejected', 'Duplicate']);

  const no = await page({ at: '/findings/5', answers: { 'POST /api/findings/5/report': new Error('This report is with the platform already.') } });
  await no.click('[data-fx="write"]');
  assert.equal(no.toasts.at(-1), 'error | No report written | This report is with the platform already.');
});

test('the report of a hit that waits behind the others of its scan can be asked for', async () => {
  const shown = async (writeup) => {
    const p = await page({ at: '/findings/5', items: [finding({ module: 'nuclei', scan_id: 's1', draft_md: '# T', writeup })] });
    return [p.text('.fx-ready'), p.$$('[data-fx="write"]').length];
  };
  assert.deepEqual(await shown({ state: 'queued', ask: 'hit' }), ['Waiting for the AI to look at it.', 1]);
  assert.deepEqual(await shown({ state: 'running', ask: 'hit' }), ['Writing the report…', 0]);
  assert.deepEqual(await shown({ state: 'queued', ask: 'write' }), ['Writing the report…', 0]);
});

test('one line says what a report still needs; the text is copied for its platform as it is', async () => {
  const writeup = {
    checked: true, verdict: 'NEEDS FIXES',
    critical: [{ issue: 'The effect is not shown', fix: 'Read it back as the owner', by: 'operator' }],
    major: [{ issue: 'The title names no impact', fix: 'The title names no impact', by: 'report' }],
    minor: [{ issue: 'A long step', by: 'report' }],
    changed: ['severity high → medium', 'CVSS 9.3 → <b>6.5</b>'],
    duplicates: { near: [{ ref: 'finding 9', finding: 9, title: 'IDOR in carts', state: 'new' }, { ref: 'h1 4', url: 'https://hackerone.com/reports/4', title: 'Orders' }] },
  };
  const text = '# T\n\n```http\nGET / HTTP/1.1\nCookie: s=1\n```';
  const asks = (ask) => ({ 'POST /api/findings/5/report': { writeup: { state: 'queued', ask } } });
  const p = await page({ at: '/findings/5', items: [finding({ report_md: text, writeup })], answers: asks('write') });
  assert.equal(p.text('.fx-ready summary'), '2 things to fix');
  assert.deepEqual(p.$$('.fx-ready h5').map((e) => e.textContent), ['For you to do', 'To fix in the text', 'Small things', 'Changed on the finding', 'Similar reports']);
  assert.deepEqual(p.$$('.fx-ready li').map((e) => e.textContent), ['The effect is not shown Read it back as the owner', 'The title names no impact', 'A long step', 'severity high → medium', 'CVSS 9.3 → <b>6.5</b>', 'finding 9: IDOR in carts new', 'HackerOne #4: Orders']);
  assert.deepEqual(p.$$('.fx-ready a').map((e) => e.attrs.href), ['/findings/9', 'https://hackerone.com/reports/4']);
  assert.equal(p.text('[data-fx="copy"]'), 'Copy for HackerOne');
  await p.click('[data-fx="copy"]');
  assert.equal(p.went.at(-1), `copy ${text}`);
  await p.click('.fx-ready [data-fx="write"]');
  assert.equal(p.text('.fx-ready'), 'Writing the report…');

  const line = async (w) => (await page({ at: '/findings/5', items: [finding({ report_md: text, writeup: w })] })).text('.fx-ready');
  assert.match(await line({ checked: true, verdict: 'DO NOT SUBMIT', duplicates: { same: { ref: 'h1 4', title: 'Orders', why: 'the same missing check' } } }), /^Same bug as HackerOne #4.*The same bug.*HackerOne #4: Orders the same missing check/);
  assert.match(await line({ checked: true, verdict: 'DO NOT SUBMIT', critical: [{ issue: 'Not a bug' }] }), /^Do not submit/);
  assert.match(await line({ checked: false, secrets: true, problem: 'no AI is set up' }), /^Not checked yet.*no AI is set up.*The passwords and tokens of this report cannot be read any more\..*Write in full and check$/);

  // A text of a person is replaced only after a question.
  const own = await page({ at: '/findings/5', items: [finding({ platform: '', report_md: text, writeup: { ...writeup, own: true } })], answers: asks('check') });
  assert.equal(own.text('[data-fx="copy"]'), 'Copy report');
  own.confirm = false;
  await own.click('[data-fx="rewrite"]');
  assert.equal(own.asked.length, 1);
  assert.equal(own.sent('POST').length, 0);
  await own.click('[data-fx="check"]');
  assert.deepEqual(own.sent('POST')[0][1], { action: 'check' });
  assert.equal(own.text('.fx-ready'), 'Checking the report…');
});

test('a finding whose proof may be a decoy says so over its report, until a person sets the status', async () => {
  const reason = 'Not confirmed in the hunt: the proof looks like a decoy. Check it by hand, then set the status.';
  const held = (over) => finding({ module: 'hunt', hunt_check: 'not_verified', report_md: '# Leak', ai: { provider: 'autoar-hunt', reason }, ...over });
  const set = 'PATCH /api/findings/5';
  const p = await page({ at: '/findings/5', items: [held()], answers: { [set]: () => ({ finding: held({ bug_status: 'confirmed', bug_status_set: true }) }) } });
  assert.equal(p.text('#fx-decoy'), reason.replace('hunt', 'AutoAi run'));
  await p.pick('#fx-p-status [data-fx-set="status"]', 'confirmed');
  assert.deepEqual(p.sent('PATCH')[0][1], { bug_status: 'confirmed' });
  assert.equal(p.text('#fx-decoy'), '');
  const doubted = 'Confirmed in the hunt, but the proof may be a decoy. Check it by hand.';
  assert.equal((await page({ at: '/findings/5', items: [held({ bug_status: 'confirmed', hunt_check: 'verified', ai: { provider: 'autoar-hunt', reason: doubted } })] })).text('#fx-decoy'), doubted.replace('hunt', 'AutoAi run'));

  for (const over of [{ report_md: '' }, { ai: { provider: 'autoar-hunt', reason: 'Confirmed in the hunt.' } }, { ai: undefined }, { ai: { provider: 'openai', reason: 'a decoy' } }]) {
    assert.equal((await page({ at: '/findings/5', items: [held(over)] })).text('#fx-decoy'), '');
  }
});

test('what the AI said about a hit of a scan is a chip in its row, a line over its report, and a filter', async () => {
  const why = `It is a login page. ${EVIL}`;
  const hit = (id, over) => finding({ id, module: 'nuclei', scan_id: 's1', short: 'Lists accounts', ...over });
  const items = [hit(5, { ai_look: 'not_this_bug', ai_look_why: why }), hit(6, { ai_look: 'confirmed' }), hit(7, { ai_look: 'undecided' }), hit(8), hit(9, { ai_look: EVIL, ai_look_why: EVIL })];
  const p = await page({ items });
  inert(p);
  assert.deepEqual(p.$$('.fx-proof').map((e) => [e.textContent, e.attrs.title, e.classList.contains('ok')]), [['AI: not this bug', why, false], ['AI: confirmed', '', true]]);
  assert.deepEqual(p.$$('td.fx-c-status .fx-pill').map((e) => e.dataset.status), Array(5).fill('pending')); // it changes no status

  assert.deepEqual(p.$$('#fx-look option').map((e) => `${e.attrs.value}|${e.textContent}`), ['|AI: anything', 'confirmed|AI: confirmed', 'not_this_bug|AI: not this bug', 'not_looked|AI: not looked at yet']);
  await p.pick('#fx-look', 'not_looked');
  assert.equal(p.lists().at(-1).ai_look, 'not_looked');
  assert.equal(p.went.at(-1), 'replace /findings?look=not_looked');
  assert.deepEqual(p.$$('#fx-tags .tri-chip').map((e) => e.textContent.trim()), ['AI: not looked at yet']);
  assert.equal((await page({ stored: { ...p.stored } })).lists().at(-1).ai_look, 'not_looked'); // the next visit starts with it
  assert.equal((await page({ at: '/findings?look=not_this_bug' })).lists().at(-1).ai_look, 'not_this_bug');
  assert.equal((await page({ at: '/findings?look=nope&severity=high' })).lists().at(-1).ai_look, undefined);

  for (const [n, says] of [[5, `AI: not this bug ${why}`], [6, 'AI: confirmed'], [7, ''], [8, ''], [9, '']]) {
    const one = await page({ at: `/findings/${n}`, items });
    inert(one);
    assert.equal(one.text('#fx-looked'), says);
  }
});

test('the filter for what the AI said is taken away by its tag', async () => {
  const p = await page({ at: '/findings?look=confirmed' });
  await p.click('[data-fx-untag="0"]');
  assert.equal(p.lists().at(-1).ai_look, undefined);
  assert.equal(p.$('#fx-look').value, '');
});

test('an opened readiness line stays open, and a report that did not change is left alone', async () => {
  const f = finding({ report_md: '# T', writeup: { checked: true, verdict: 'NEEDS FIXES', major: [{ issue: 'x' }] } });
  const p = await page({ at: '/findings/5', items: [f] });
  p.$('.fx-ready').open = true;
  await p.click('.fx-md'); // to mark or read the text below
  assert.equal(p.$('.fx-ready').open, true);

  Object.assign(f, { writeup: { state: 'running', ask: 'check' } });
  const run = await page({ at: '/findings/5', items: [f] });
  const shown = run.$('.fx-md');
  await run.timers.filter((t) => t.ms === 4000).at(-1).fn();
  assert.equal(run.$('.fx-md'), shown);
});

test('Markdown becomes headings, lists, code, tables and links', async () => {
  const html = async (report_md) => {
    const show = (e) => (typeof e === 'string' ? e : `<${e.tag}${e.tag === 'a' ? ` ${e.attrs.href}` : ''}>${e.kids.map(show).join('')}</>`);
    return (await page({ at: '/findings/5', items: [finding({ report_md })] })).$('.fx-md').kids.map(show).join('');
  };
  assert.equal(await html('# A\n### B **c**\ntext *it* `x*y*`\nmore'), '<h4>A</><h6>B <strong>c</></><p>text <em>it</> <code>x*y*</><br></>more</>');
  assert.equal(await html('```http\nGET / <b>\n\n# no\n```\nafter'), '<pre>GET / <b>\n\n# no</><p>after</>');
  assert.equal(await html('1. a\n   - b\n   - c\n2. d\n   e\n\n- f'), '<ol><li>a<ul><li>b</><li>c</></></><li>d<br></>e</></><ul><li>f</></>');
  assert.equal(await html('| a | b |\n|---|:-:|\n| 1 | `2` |\n\n> q\n---'), '<table><thead><tr><th>a</><th>b</></></><tbody><tr><td>1</><td><code>2</></></></></><blockquote>q</><hr></>');
  assert.equal(await html('[a](https://e.example/x_(1)) and https://e.example/y. ![p](http://e.example/p.png)'), '<p><a https://e.example/x_(1)>a</> and <a https://e.example/y>https://e.example/y</>. <a http://e.example/p.png>p</></>');
  assert.equal(await html('[a](javascript:alert(1)) [b](/x) a | b'), '<p>[a](javascript:alert(1)) [b](/x) a | b</>');
  // A target can send very long lines. They must not freeze the page: each of these took six seconds.
  const start = Date.now();
  assert.match(await html(`http://a${'.'.repeat(1e5)}x\n\n|a|\n|${'-'.repeat(1e5)}x`), /^<p><a http:/);
  assert.ok(Date.now() - start < 4000, `${Date.now() - start} ms`);
});

test('comments are added and deleted, an unsent one is kept', async () => {
  const p = await page({ at: '/findings/5', comments: [{ id: 9, author: 'mia', body: 'Retested', created_at: 1766361600 }] });
  assert.match(p.text('#fx-comments'), /^mia · .*Retested$/);
  await p.type('#fx-comment', 'unsent');
  await p.fire(p.$('#fx-comment'), 'keydown', { key: 'Escape' });
  await p.click('[data-fx-open="5"]');
  assert.equal(p.$('#fx-comment').value, 'unsent');
  await p.fire(p.$('#fx-comment-form'), 'submit');
  assert.deepEqual(p.sent('POST'), [['POST /api/findings/5/comments', { body: 'unsent' }]]);
  assert.equal(p.$('#fx-comment').value, '');
  await p.click('[data-fx-uncomment="9"]');
  assert.deepEqual(p.sent('DELETE'), ['DELETE /api/findings/5/comments/9']);
});

const MB = 1024 * 1024;
const file = (over = {}) => ({ id: 1, name: 'poc.png', type: 'image/png', size: 2048, author: 'mia', created_at: 1766361600, ...over });
const HAR = file({ id: 2, name: 'login.har', type: 'application/json', size: 900 });
const local = (name, size = 10, type = '') => ({ name, size, type });

test('files: pictures as previews that load when they are seen, everything else as a row, nothing when there are none', async () => {
  const none = await page({ at: '/findings/5' });
  assert.equal(none.text('#fx-files'), 'FilesAdd files');
  const files = [file(), HAR, file({ id: 3, name: 'large.png', size: 10 * MB + 1 }), file({ id: 4, name: 'logo.svg', type: 'image/svg+xml' }), file({ id: 5, name: 'run.mp4', type: 'video/mp4' }), file({ id: 6, name: 'b.webp', type: 'image/webp', size: 10 * MB })];
  const p = await page({ at: '/findings/5', files });
  assert.deepEqual(p.$$('.fx-tiles .fx-file-name').map((e) => e.textContent), ['poc.png', 'b.webp']);
  assert.deepEqual(p.$$('button.fx-file-name').map((e) => e.textContent), ['login.har', 'large.png', 'logo.svg', 'run.mp4']);
  assert.match(p.text('#fx-files'), /login\.har900 B/);
  assert.match(p.$('.fx-tiles .fx-file-name').attrs.title, /^poc\.png · 2048 B · mia · .*2025/);
  assert.deepEqual([p.$$('[data-fx-unfile]').length, p.$$('.tk-icon-btn[data-fx-download]').length], [6, 6]);
  assert.deepEqual(p.fetched, [], 'no bytes before anybody looks');
  const [first] = p.watched;
  await p.see(first);
  assert.deepEqual([p.fetched, p.$$('.fx-picture img').map((e) => e.attrs.src), p.watched.length], [['1'], ['blob:1-1'], 1]);
  inert(p);
  const failed = await page({ at: '/findings/5', answers: { 'GET /api/findings/5/files': new Error(EVIL) } });
  assert.match(failed.text('#fx-files'), /The files could not be loaded: "><img/);
  inert(failed);
});

test('a picture opens large; a click, Escape and Back close it and leave the finding open', async () => {
  const p = await page({ at: '/findings/5', files: [file({ name: EVIL }), file({ id: 3 })], answers: { 'FETCH 3': 404 } });
  await p.see(...p.watched);
  assert.equal(p.$$('.fx-picture img').length, 1);
  await p.click('[data-fx-picture="1"]');
  assert.deepEqual([p.$('dialog img').attrs.src, p.$('dialog').attrs['aria-label'], p.$('dialog').open, p.fetched], ['blob:1-1', EVIL, true, ['1', '3']]);
  inert(p);
  await p.fire(p.$('dialog'), 'keydown', { key: 'Escape' });
  assert.ok(p.$('#fx-panel'), 'Escape is for the picture');
  await p.click('dialog [data-fx-download="1"]');
  assert.deepEqual([p.clicked.at(-1).href, p.clicked.at(-1).download, p.fetched.length], ['blob:1-1', EVIL, 2], 'what is here is not loaded again');
  await p.click('dialog img', { detail: 2 });
  assert.ok(p.$('dialog'), 'the second click of a double one');
  await p.click('dialog img');
  assert.equal(p.$$('dialog').length, 0);
  assert.equal((p.window.on.popstate || []).length, 0);
  await p.click('[data-fx-picture="3"]');
  assert.deepEqual([p.toasts, p.$$('dialog').length], [['error | Not opened | This finding or file does not exist any more.'], 0]);
  await p.click('[data-fx-picture="1"]');
  p.history.state = { fx: 1 };
  p.history.back();
  assert.equal(p.$$('dialog').length + p.$$('#fx-panel').length, 0);
  assert.equal(p.blobs.size, 0, 'the addresses of the pictures are released');
});

test('another file is downloaded with the sign-in, and a refusal is said', async () => {
  const p = await page({ at: '/findings/5', files: [HAR, file({ id: 3, name: 'x.zip', type: 'application/zip' }), file({ id: 4, name: 'y.zip', type: 'application/zip' })], answers: { 'FETCH 3': 502, 'FETCH 4': 401 } });
  await p.click('button.fx-file-name');
  assert.deepEqual([p.fetched, p.clicked.at(-1).download, p.clicked.at(-1).href], [['2?download=1'], 'login.har', 'blob:2-1']);
  p.timers.at(-1).fn();
  assert.equal(p.blobs.size, 0);
  await p.click('.tk-icon-btn[data-fx-download="3"]');
  await p.click('.tk-icon-btn[data-fx-download="4"]');
  assert.deepEqual(p.toasts, ['error | Not downloaded | HTTP 502', 'error | Not downloaded | Session expired. Sign in again.']);
  assert.ok(p.went.includes('sign in'));
  assert.equal(p.$$('.fx-busy').length, 0);
});

test('a file is deleted after a question, and its picture is released', async () => {
  const p = await page({ at: '/findings/5', files: [file(), HAR] });
  await p.see(...p.watched);
  p.confirm = false;
  await p.click('[data-fx-unfile="1"]');
  assert.deepEqual([p.asked, p.sent('DELETE')], [['Delete poc.png?\nThis cannot be undone.'], []]);
  p.confirm = true;
  p.$('[data-fx-unfile="1"]').focus();
  p.files.shift();
  await p.click('[data-fx-unfile="1"]');
  assert.deepEqual([p.sent('DELETE'), p.$$('.fx-file').length, p.blobs.size], [['DELETE /api/findings/5/files/1'], 1, 0]);
  assert.equal(p.document.activeElement, p.$('[data-fx="files"]'), 'the keyboard goes on from the button');
});

test('a picture that is still loading when the finding closes leaves nothing behind', async () => {
  let arrive;
  const p = await page({ at: '/findings/5', files: [file()], answers: { 'FETCH 1': new Promise((r) => { arrive = r; }) } });
  await p.see(...p.watched);
  await p.click('[data-fx="close"]');
  arrive(200);
  await settle();
  assert.deepEqual([p.fetched, p.blobs.size, p.toasts], [['1'], 0, []]);
});

test('a click on a picture that is still loading says nothing when the finding is left', async () => {
  const leave = {
    close: (p) => p.click('[data-fx="close"]'),
    'open another': (p) => p.window.FindingsPage.openDetail(6),
    'open it again': async (p) => { await p.click('[data-fx="close"]'); await p.window.FindingsPage.openDetail(5); },
  };
  for (const [how, go] of Object.entries(leave)) {
    for (const last of ['FETCH 1', 'BLOB 1']) { // it is given up on its way, or all of it is just here
      let arrive;
      const p = await page({ at: '/findings/5', items: [finding(), finding({ id: 6 })], files: [file()], answers: { [last]: new Promise((r) => { arrive = r; }) } });
      await p.click('[data-fx-picture="1"]');
      await go(p);
      arrive(200);
      await settle();
      assert.deepEqual([p.fetched, p.blobs.size, p.toasts, p.$$('dialog').length], [['1'], 0, [], 0], `${how}, ${last}`);
    }
  }
});

test('chosen files are sent one after the other, with their progress', async () => {
  const p = await page({ at: '/findings/5' });
  await p.click('[data-fx="files"]');
  const input = p.$('#fx-file');
  assert.deepEqual([p.clicked.at(-1), 'multiple' in input.attrs], [input, true]);
  const chosen = [local(EVIL), local('run.mp4', 100 * MB), local('film.mov', 100 * MB + 1)];
  input.files = chosen;
  await p.fire(input, 'change');
  assert.deepEqual(p.toasts, ['error | film.mov not added | A file can have 100 MB at most.']);
  assert.equal(p.uploads.length, 1);
  const says = () => p.$$('#fx-uploads .fx-n').map((e) => e.textContent);
  const [one] = p.uploads;
  assert.deepEqual([one.call, one.headers, one.parts], ['POST /api/findings/5/files', { Authorization: 'Bearer test' }, [['file', chosen[0]]]]);
  assert.deepEqual(says(), ['0%', 'Waiting']);
  inert(p);
  await one.sent(0.425);
  assert.deepEqual([says(), p.$('#fx-uploads progress').attrs.value], [['42%', 'Waiting'], '42']);
  await one.sent(1);
  assert.deepEqual(says(), ['Saving…', 'Waiting']);

  // The finding can be closed meanwhile, and opened again.
  await p.click('[data-fx="close"]');
  p.files.push(file({ name: 'one' }));
  await one.answer(201, { file: file() });
  await p.window.FindingsPage.openDetail(5);
  await settle();
  assert.deepEqual([p.uploads.length, says(), p.text('#fx-file-list')], [2, ['0%'], 'one']);
  p.files.push(HAR);
  await p.uploads[1].answer(201, { file: HAR });
  assert.deepEqual([says(), p.text('#fx-file-list .fx-tiles'), p.text('button.fx-file-name'), p.toasts.length], [[], 'one', 'login.har', 1]);
});

test('a refused file is said in plain words; a full finding is not asked again for the rest', async () => {
  const p = await page({ at: '/findings/5' });
  const choose = async (...files) => { p.$('#fx-file').files = files; await p.fire(p.$('#fx-file'), 'change'); };
  await choose(local('a'), local('b'), local('c'), local('d'), local('e'), local('f'));
  await p.uploads[0].answer(413);
  await p.uploads[1].answer(400, { error: 'the file is empty' });
  await p.uploads[2].answer(0);
  await p.uploads[3].answer(409, { error: 'this finding has 50 files already' });
  assert.equal(p.uploads.length, 4);
  assert.deepEqual(p.toasts, ['error | a not added | A file can have 100 MB at most.', 'error | b not added | the file is empty',
    'error | c not added | It could not be read or sent. A folder has to be zipped first.', 'error | 3 files not added | this finding has 50 files already']);
  assert.equal(p.$$('#fx-uploads .fx-file').length, 0);
  await choose(local('g'));
  await p.uploads[4].answer(401);
  assert.deepEqual([p.toasts.at(-1), p.went.at(-1)], ['error | g not added | Session expired. Sign in again.', 'sign in']);
});

test('a list of files read before a new one came does not hide it', async () => {
  const waiting = [];
  const p = await page({ at: '/findings/5', answers: { 'GET /api/findings/5/files': () => new Promise((r) => waiting.push(r)) } });
  p.$('#fx-file').files = [local('poc.png')];
  await p.fire(p.$('#fx-file'), 'change');
  await p.uploads[0].answer(201, { file: file() });
  waiting[1]({ files: [file()] });
  await settle();
  waiting[0]({ files: [] });
  await settle();
  assert.equal(p.text('.fx-tiles'), 'poc.png');
  await p.click('[data-fx-unfile="1"]');
  assert.equal(p.asked.length, 1);
});

test('files are dropped on an open finding; dragged text is left to the browser', async () => {
  const p = await page({ at: '/findings/5' });
  const drag = (type, types, files = []) => p.fire(p.$('#fx-comment'), type, { dataTransfer: { types, files } });
  assert.ok(!(await drag('dragover', ['text/plain'])).defaultPrevented);
  assert.ok(!p.$('#fx-panel').classList.contains('fx-drop'));
  const over = await drag('dragover', ['Files']);
  assert.deepEqual([over.defaultPrevented, over.dataTransfer.dropEffect, p.$('#fx-panel').classList.contains('fx-drop')], [true, 'copy', true]);
  p.timers.at(-1).fn(); // the pointer left
  assert.ok(!p.$('#fx-panel').classList.contains('fx-drop'));
  await drag('dragover', ['Files']);
  await drag('drop', ['Files'], [local('a.har'), local('b.har')]);
  assert.ok(!p.$('#fx-panel').classList.contains('fx-drop'));
  assert.deepEqual(p.$$('#fx-uploads .fx-file-name').map((e) => e.textContent), ['a.har', 'b.har']);
});

test('a pasted picture becomes a file, in the comment box too; pasted text and other fields stay as they are', async () => {
  const p = await page({ at: '/findings/5' });
  const shot = local('image.png', 10, 'image/png');
  const count = () => p.$$('#fx-uploads .fx-file').length;
  assert.ok((await p.paste(p.$('#fx-panel'), [shot])).defaultPrevented);
  assert.equal(count(), 1);
  await p.paste(p.$('#fx-panel'), [local('notes.pdf', 10, 'application/pdf')]);
  assert.equal(count(), 1, 'only pictures are pasted');
  assert.ok((await p.fire(p.$('#fx-panel'), 'beforepaste')).defaultPrevented, 'Safari asks first');
  const box = p.$('#fx-comment');
  box.focus();
  assert.ok(!(await p.fire(box, 'beforepaste')).defaultPrevented);
  assert.ok(!(await p.paste(box, [], 'some text')).defaultPrevented);
  assert.ok(!(await p.paste(box, [shot], 'a\tb\nc\td')).defaultPrevented, 'cells of a table are text');
  assert.equal(count(), 1);
  await p.paste(box, [shot]);
  await p.paste(box, [local('poc.png', 10, 'image/png')], 'poc.png');
  await p.paste(box, [shot], 'https://example.com/a.png');
  assert.equal(count(), 4);
  p.$('#fx-title').focus();
  await p.paste(p.$('#fx-title'), [shot]);
  p.$('#fx-search').focus();
  await p.paste(p.$('#fx-search'), [shot]);
  assert.equal(count(), 4);
  await p.click('[data-fx="share"]');
  p.document.activeElement = p.document.body;
  assert.ok(!(await p.paste(p.document.body, [shot])).defaultPrevented, 'a dialog is over the finding');
  await p.click('.ff-dialog [data-close]');
  await p.click('[data-fx="close"]');
  p.document.activeElement = p.document.body;
  assert.ok(!(await p.paste(p.document.body, [shot])).defaultPrevented, 'no finding is open');
  assert.equal(p.uploads.length, 1);
});

test('the menu of a finding: Discord, its scan or hunt, sharing and deleting', async () => {
  const p = await page({ at: '/findings/5', items: [finding({ scan_id: 's1', collab: { collaborators: [{ name: 'mia', split: 40 }] } })], answers: { 'POST /api/findings/5/notify': new Error('no findings webhook configured') } });
  assert.deepEqual(p.$$('#fx-panel .eg-menu-item').map((e) => e.textContent), ['Copy link', 'Copy ID', 'Open scan', 'Share with a collaborator', 'Delete']);
  await p.click('[data-fx="discord"]');
  assert.equal(p.toasts.at(-1), 'error | Not sent | no findings webhook configured');
  await p.click('[data-fx="scan"]');
  assert.equal(p.went.at(-1), 'scan s1');
  await p.click('[data-fx="share"]');
  p.$$('.fx-mate [name="name"]')[1].value = ' noor ';
  p.$$('.fx-mate [name="split"]')[1].value = '12.5';
  await p.submit();
  assert.deepEqual(p.sent('POST /api/findings/5/collab')[0][1], { collaborators: [{ name: 'mia', split: 40 }, { name: 'noor', split: 12.5 }] });
  await p.click('#fx-panel [data-fx="delete"]');
  assert.match(p.asked.at(-1), /^Delete this finding\?/);
  assert.deepEqual(p.sent('POST /api/findings/bulk-delete')[0][1], { ids: [5] });
  assert.equal(p.$$('#fx-panel').length, 0);

  const notes = 'Found by AutoAR Hunt (hunt 3)\nOpen in AutoAR Hunt: /hunts/function/findings/detail/?id=12\n\nText';
  const hunt = await page({ at: '/findings/5', items: [finding({ scan_id: 's1', notes })] });
  assert.equal(hunt.$$('#fx-panel .eg-menu-item')[2].textContent, 'Open the AutoAi run');
  assert.match(hunt.text('#fx-report'), /Found by AutoAi \(hunt 3\)/);
  assert.doesNotMatch(hunt.text('#fx-report'), /AutoAR Hunt/);
  await hunt.click('[data-fx="hunt"]');
  assert.equal(hunt.went.at(-1), 'hunt /function/findings/detail/?id=12');
  const odd = await page({ at: '/findings/5', items: [finding({ notes: notes.replace('/hunts/function', '//evil.example/function') })] });
  assert.deepEqual(odd.$$('#fx-panel .eg-menu-item').map((e) => e.textContent), ['Copy link', 'Copy ID', 'Share with a collaborator', 'Delete']);
});

test('a reminder: at a day and time, once or again and again, changed and taken away', async () => {
  const f = finding({ title: 'SSRF' });
  let made = 0;
  const p = await page({ at: '/findings/5', items: [f], answers: { 'POST /api/findings/5/remind': (b) => (b.days === 0
    ? { id: 5, remind_at: 0, remind_repeat: '', remind_start: '', remind_zone: '' }
    : b.at.startsWith('2020') ? new Error('that time has passed')
      : { id: 5, remind_at: made = new Date(b.at.replace(' ', 'T')).getTime() / 1000, remind_repeat: b.repeat, remind_start: b.at.replace(' ', 'T'), remind_zone: b.timezone }) } });
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const said = (often) => new Date(made * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) + often;
  const field = (name) => p.$(`.ff-dialog [name="${name}"]`);
  assert.equal(p.text('#fx-p-remind'), '');
  assert.equal(p.$$('.fx-bell').length, 0);

  // It starts with tomorrow at nine and does not repeat.
  await p.click('.fx-panel-head [data-fx="remind"]');
  const day = new Date(Date.now() + 86400000);
  assert.deepEqual([field('date').value, field('time').value, field('repeat').value],
    [[day.getFullYear(), day.getMonth() + 1, day.getDate()].map((n) => String(n).padStart(2, '0')).join('-'), '09:00', '']);
  assert.deepEqual(p.$$('.ff-dialog option').map((o) => o.textContent), ['Does not repeat', 'Every day', 'Every week', 'Every 2 weeks', 'Every month', 'Every 3 months', 'Every year']);
  p.fill({ date: '2020-01-01' });
  await p.submit();
  assert.match(p.text('.ff-err'), /that time has passed/);
  p.fill({ date: '2099-01-31', time: '18:30', repeat: 'monthly' });
  await p.submit();
  assert.deepEqual(p.sent('POST /api/findings/5/remind').at(-1)[1], { at: '2099-01-31 18:30', timezone: zone, repeat: 'monthly' });
  assert.equal(p.$('#fx-p-remind .fx-edit').textContent, said(', every month'));
  assert.equal(p.$('.fx-bell').attrs.title, `Reminder: ${said(', every month')}`);

  // Changed: one that repeats shows its first day, also when it has moved on since.
  await p.click('#fx-p-remind .fx-edit');
  assert.deepEqual([field('date').value, field('time').value, field('repeat').value], ['2099-01-31', '18:30', 'monthly']);
  p.fill({ repeat: '' });
  await p.submit();
  assert.equal(p.$('#fx-p-remind .fx-edit').textContent, said(''));

  await p.click('[data-fx="unremind"]');
  assert.deepEqual(p.sent('POST /api/findings/5/remind').at(-1)[1], { days: 0 });
  assert.equal(p.text('#fx-p-remind'), '');
  assert.equal(p.$$('.fx-bell').length, 0);

  const odd = await page({ at: '/findings/5', items: [finding({ remind_at: 4073652000, remind_repeat: EVIL, remind_start: EVIL, remind_zone: EVIL })] });
  await odd.click('#fx-p-remind .fx-edit');
  assert.ok(odd.$('.ff-dialog'));
});

test('the link and the number of a finding are copied, and shown when the browser refuses', async () => {
  const p = await page({ at: '/findings/5' });
  await p.click('[data-fx="copy-link"]');
  await p.click('[data-fx="copy-id"]');
  await p.click('[data-fx-row="5"] [data-fx-copy="5"]');
  assert.deepEqual(p.went, ['copy https://autoar.example.com/findings/5', 'copy 5', 'copy 5']); // and no row opened
  assert.equal(p.toasts.at(-1), 'success | Copied | 5');
  p.window.copyToClipboard = async () => { throw new Error('not allowed'); };
  await p.click('[data-fx="copy-link"]');
  assert.equal(p.asked.at(-1), 'Copy this: https://autoar.example.com/findings/5');
});

test('Add finding, Import scan, Bulk add and Sync reports send what was filled in', async () => {
  let refuse = true;
  const p = await page({ answers: {
    'POST /api/findings': () => (refuse ? new Error('PoC required: high severity') : {}),
    'POST /api/findings/bulk-add': (b) => (b.dry_run ? { total: 3, duplicates: 1, errors: 1, rows: [{ title: 'One', severity: 'low', host: 'a.example.com', program: 'acme', platform: 'h1' }, { title: 'Two', duplicate_of: 4 }, { title: 'Three', error: 'no title' }] } : { created: 1 }),
    'POST /api/submissions/sync': { started: true, syncing: true },
  } });
  await p.click('[data-fx="add"]');
  assert.ok(p.$('#view-findings').inert);
  p.fill({ title: ' SSRF ', host: 'https://app.example.com/x', program: 'h1 acme', severity: 'high', text: 'What I saw' });
  await p.submit();
  assert.equal(p.text('.ff-err'), 'Confirmed, High and Critical need proof: write what you found in the report and save it.');
  refuse = false;
  await p.submit();
  assert.deepEqual(p.sent('POST /api/findings').at(-1)[1], { title: 'SSRF', host: 'app.example.com', platform: 'h1', program: 'acme', severity: 'high', status: 'discovered', source: 'manual', notes: 'What I saw', evidence: 'What I saw' });
  assert.equal(p.$$('.ff-dialog').length, 0);
  assert.equal(p.$('#view-findings').inert, false);
  await p.click('[data-fx="add"]');
  await p.history.back();
  assert.equal(p.$$('.ff-dialog').length, 0);
  assert.equal(p.$('#view-findings').inert, false);

  await p.click('[data-fx="import"]');
  p.fill({ scan: 'scan-1' });
  await p.submit();
  assert.deepEqual(p.sent('POST /api/findings/import-scan')[0][1], { scan_id: 'scan-1', include_info: false });
  assert.equal(p.text('#fx-tags'), 'Scan scan-1');

  await p.click('[data-fx="bulk"]');
  p.fill({ text: '# One\n…', program: 'h1 acme' });
  await p.submit();
  assert.equal(p.text('.fx-preview'), 'One low · a.example.com · h1 acmeTwo Already there as #4Three no title');
  assert.equal(p.text('.ff-dialog [type="submit"]'), 'Add 1');
  await p.fire(p.$('.ff-dialog [name="text"]'), 'input');
  assert.equal(p.text('.ff-dialog [type="submit"]'), 'Preview');
  await p.submit();
  await p.submit();
  assert.deepEqual(p.sent('POST /api/findings/bulk-add').map((c) => c[1].dry_run), [true, true, false]);
  assert.deepEqual(p.sent('POST /api/findings/bulk-add')[2][1], { text: '# One\n…', defaults: { program: 'h1 acme', status: 'drafted' }, dry_run: false });
  await p.click('[data-fx="bulk"]');
  p.fill({ text: '{"findings":[{"title":"J"}]}' });
  await p.submit();
  assert.deepEqual(p.sent('POST /api/findings/bulk-add').at(-1)[1].findings, [{ title: 'J' }]);
  await p.fire(p.document.body, 'keydown', { key: 'Escape' });
  assert.equal(p.$$('.ff-dialog').length, 0);

  await p.click('[data-fx="sync"]');
  assert.equal(p.toasts.at(-1), 'info | Reading your reports | New ones appear here in a few minutes. This also happens by itself every 15 minutes.');
  assert.equal(p.lists().at(-1).report_state, 'submitted,accepted,rejected,duplicate');
});

test('Collabs lists who shares what, can be narrowed to one person and sets the platform status', async () => {
  const shared = (id, mates, more = {}) => finding({ id, collab: { collaborators: mates, platform_status: 'triaged', bounty: 900, ...more } });
  const p = await page({ collabs: { total: 2, people: [{ name: 'You', findings: 2, earned: 900 }, { name: 'Mia', findings: 2 }, { name: 'noor', findings: 1 }],
    findings: [shared(5, [{ name: 'mia', split: 40 }]), shared(6, [{ name: 'mia', split: 20 }, { name: 'noor', split: 30 }])] } });
  await p.click('[data-fx-tab="collabs"]');
  assert.deepEqual(p.$$('td.fx-c-share').map((e) => e.textContent), ['60%', '50%']);
  assert.deepEqual(p.$$('td.fx-c-with').map((e) => e.textContent), ['mia 40%', 'mia 20%noor 30%']);
  assert.deepEqual(p.$$('[data-fx-mate] option').map((e) => e.textContent), ['Everyone', 'Mia (2)', 'noor (1)']);
  assert.doesNotMatch(p.text('#fx-results'), /900|bounty/i);
  await p.pick('[data-fx-mate]', 'noor');
  assert.equal(p.$$('[data-fx-row]').length, 1);
  await p.pick('[data-fx-answer="6"]', 'resolved');
  assert.deepEqual(p.sent('POST')[0], ['POST /api/findings/6/collab', { platform_status: 'resolved' }]);
});

test('an open finding says who else is on its report', async () => {
  const p = await page({ at: '/findings/5', items: [finding({ collab: { collaborators: [{ name: EVIL, split: 0 }, { name: 'noor', split: 30 }] } })] });
  assert.deepEqual(p.$$('#fx-p-mates .eg-tag').map((e) => e.textContent), [EVIL, 'noor 30%']);
  const alone = await page({ at: '/findings/5', items: [finding()] });
  assert.equal(alone.$('#fx-p-mates').textContent, '');
});

test('the page has the few things that were asked for and none of the old ones', async () => {
  const all = finding({ ai: { verdict: 'likely', confidence: 90, reason: 'because', model: 'm', provider: 'p' }, validation: { verdict: 'confirmed' }, cve: 'CVE-2026-1', cvss: 8, source: 'scan:s1', owner: 'mia',
    poc_ref: 'https://poc.example.com', remind_at: 1766361600, last_seen: 1766361600, report_md: 'Text', scan_id: 's1', module: 'nuclei', template_id: 't', collab: { bounty: 900 } });
  const p = await page({ at: '/findings/5', items: [all] });
  assert.deepEqual(p.$$('#fx-panel h3').map((e) => e.textContent), ['Report', 'Files', 'Comments']);
  assert.deepEqual(p.$$('.fx-fields span').map((e) => e.textContent).filter((t) => /^[A-Z][a-z]+( link)?$/.test(t)), ['Status', 'Report', 'Severity', 'Program', 'Host', 'Report link', 'Reminder']);
  assert.deepEqual(p.$$('#fx-panel button').map((e) => e.textContent).filter((t) => t && !/^Dec 2[12], 2025/.test(t)), ['Remind me', 'Send to Discord', 'Copy link', 'Copy ID', 'Open scan', 'Share with a collaborator', 'Delete', 'Copy for HackerOne', 'Edit', 'Add files', 'Comment']);
  const words = /\b(submit\b|agent|validat|AI\b|verdict|evidence|traffic|track|source|reference|model|re-?check|owner|PoC|seen|CVE|CVSS|fix PR|bounty|confidence)/i;
  assert.doesNotMatch(p.$('#view-findings').textContent.replace(/Submissions|Ready to submit|AI: (anything|confirmed|not this bug|not looked at yet)/g, ''), words);
  for (const e of p.$('#view-findings').all()) assert.doesNotMatch([e.attrs.title, e.attrs.placeholder, e.attrs['aria-label']].join(' '), words);
  assert.doesNotMatch(read('pages/findings.js'), /isAdmin|_me\b/, 'members see the same page');
  assert.equal(p.window.triageScan, undefined);
});

test('a link to one finding survives the start, and the menu leads back to the list', () => {
  // What navigateTo does to the address: at the start (view from the address) or on a click later.
  const goes = (at, running, view) => {
    const went = [];
    const window = { state: { _dashboardStarted: running }, addEventListener() {}, viewTitle: () => '', refreshCurrentView() {}, startPolling() {} };
    const ctx = vm.createContext({ window, console, location: { pathname: at }, history: { pushState: (s, _, url) => went.push(url) },
      document: { getElementById: () => new El('div'), querySelectorAll: () => [] } });
    for (const f of ['router-core.js', 'router-navigation.js']) vm.runInContext(read(`pages/${f}`), ctx);
    window.RouterNavigationPage.navigateTo(view || window.viewForPath(at));
    return [window.state.view, ...went];
  };
  for (const at of ['/findings', '/findings/12', '/ui/findings/12']) assert.deepEqual(goes(at, false), ['findings'], at);
  assert.deepEqual(goes('/findings/12', true, 'findings'), ['findings', '/findings']);
  assert.deepEqual(goes('/engagements', true, 'findings'), ['findings', '/findings']);
  assert.deepEqual(goes('/scans/s1', false, 'findings'), ['findings', '/findings'], 'a click while the start still loads a scan');
});

test('Found by names who sent the report, Shared with everybody else on it', async () => {
  const collab = (reporter, me, ...names) => ({ reporter, me, collaborators: names.map((name) => ({ name, split: 0 })) });
  const items = [
    finding({ id: 1, module: 'platform-report', scan_id: '', collab: collab('sam', 'Sam', 'noor') }), // ours
    finding({ id: 2, module: 'platform-report', scan_id: '', collab: collab('mia', 'sam', 'Mia', 'noor') }), // mia's, shared with us
    finding({ id: 3, module: 'platform-report', scan_id: '', collab: collab('mia', '', 'mia') }), // nobody knows who we are there
    finding({ id: 4, module: '', scan_id: '', collab: collab('sam', 'sam') }),
    finding({ id: 5, module: 'nuclei', scan_id: 's1', collab: collab('sam', 'sam') }),
    finding({ id: 6, module: 'platform-report', scan_id: '', collab: collab('<b>x</b>', '') }),
    finding({ id: 7, module: '', scan_id: '', collab: null }),
  ];
  const reporters = [{ name: 'Sam', count: 4 }, { name: 'mia', count: 2 }];
  const p = await page({ at: '/findings?finder=reporter%3Amia', items, answers: { [FIRST.replace('&brief', '&finder=reporter%3Amia&brief')]: { findings: items, total: 7, facets: { ...FACETS, reporters } } } });
  assert.deepEqual(p.$$('td.fx-c-finder').map((e) => e.textContent), ['sam', 'mia', 'mia', 'sam', 'sam · Nuclei', '<b>x</b>', 'Added by hand']);
  assert.deepEqual(p.$$('td.fx-c-mates').map((e) => e.textContent), ['noor', 'sam, noor', '', '', '', '', '']);
  assert.equal(p.lists().at(-1).finder, 'reporter:mia');
  assert.equal(p.$('#fx-finder').value, 'reporter:mia');
  assert.ok(p.$$('#fx-tags .tri-chip').some((e) => e.textContent.trim() === 'Found by: mia'));
  await p.click('[data-fx-open="2"]');
  assert.equal(p.$('#fx-p-mates').textContent, 'Found byMiaShared withsamnoor');
  assert.deepEqual(p.$$('#fx-finder option').map((e) => e.attrs.value).filter((v) => /^reporter/.test(v)), ['reporter:Sam', 'reporter:mia']);
});
