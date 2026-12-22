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
const VOID = /^(input|br|hr|path|circle|polyline|line|rect|img)$/;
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
    assert.equal(at, this, `tags do not match up in: ${html}`);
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
  addEventListener(type, fn) { (this.on[type] ||= []).push(fn); }
  removeEventListener(type, fn) { this.on[type] = this.on[type].filter((f) => f !== fn); }
  focus() { El.document.activeElement = this; }
  blur() { El.document.activeElement = null; }
  scrollIntoView() {}
}
for (const name of ['hidden', 'disabled', 'checked', 'open', 'inert']) {
  Object.defineProperty(El.prototype, name, { get() { return name in this.attrs; }, set(on) { if (on) this.attrs[name] = ''; else delete this.attrs[name]; } });
}

const settle = () => new Promise((r) => setTimeout(r, 2));
const FACETS = { total: 15, stages: { not_reviewed: 9, reportable: 4, reported: 1200, not_reportable: 7 }, no_program: 2, programs: [{ platform: 'h1', program: 'acme', count: 3 }, { platform: 'ywh', program: 'acme shop', count: 1 }] };
const STATUS = { not_reviewed: 'discovered', reportable: 'validated', reported: 'submitted', not_reportable: 'rejected' };
const finding = (over = {}) => ({ id: 5, title: 'IDOR in orders', host: 'app.example.com', program: 'acme', platform: 'h1', severity: 'medium', status: 'discovered', first_seen: 1766361600, ...over });

// page opens the Findings page over a pretend server. answers replaces the
// answer of a call ("POST /api/findings/5/notify"); an Error is thrown.
async function page({ items = [finding()], at = '/findings', answers = {}, comments = [], collabs = {}, stored = {} } = {}) {
  const document = Object.assign(new El('document'), { getElementById: (id) => document.all().find((e) => e.attrs.id === id) || null, createElement: (tag) => new El(tag), activeElement: null });
  document.body = document.add(new El('body'));
  El.document = document;
  document.body.innerHTML = shell;
  const view = document.getElementById('view-findings');
  view.classList.toggle('active', true);

  const calls = [];
  const toasts = [];
  const went = [];
  const timers = [];
  const asked = [];
  const answer = (call, url, body) => {
    if (call in answers) return typeof answers[call] === 'function' ? answers[call](body) : answers[call];
    if (url.startsWith('/api/findings?')) return { findings: items, total: items.length, facets: FACETS, collabs: 3 };
    if (url === '/api/findings/collabs') return collabs;
    const [, id, what] = /^\/api\/findings\/(\d+)(?:\/(\w+))?/.exec(url) || [];
    const f = items.find((x) => x.id === Number(id));
    if (id && !f) return new Error('finding not found');
    if (what === 'comments') return call.startsWith('GET') ? { comments } : {};
    if (what === 'stage') return { finding: Object.assign(f, { status: STATUS[body.stage], ai: null }) };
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
  const location = { pathname, search: search && `?${search}` };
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
    HuntEnginePage: { open: (p) => went.push(`hunt ${p}`) },
    FindingsSubmissions: { render: (box) => { box.innerHTML = '<p>Submissions here</p>'; }, count: async () => 140 },
  });
  class FormData {
    constructor(form) { this.form = form; }
    getAll(name) { return this.form.querySelectorAll(`[name="${name}"]`).filter((e) => e.attrs.type !== 'checkbox' || e.checked).map((e) => e.value || (e.checked ? 'on' : '')); }
    get(name) { return this.getAll(name)[0]; }
  }
  const ctx = vm.createContext({ window, document, location, history, FormData, URLSearchParams, console, CSS: { escape: (v) => v, supports: () => true },
    localStorage: { getItem: (k) => stored[k] ?? null, setItem: (k, v) => { stored[k] = v; } }, setTimeout: (fn, ms) => timers.push({ fn, ms }), clearTimeout() {} });
  for (const f of ['html-escape.js', 'ui-helpers.js', 'findings.js']) vm.runInContext(read(`pages/${f}`), ctx, { filename: f });
  window.esc = window.esc || window.HtmlEscapePage.esc;
  Object.assign(window, { timeAgo: () => '2h ago', uiConfirm: async (q) => { asked.push(q); return p.confirm; } });

  const fire = async (target, type, more = {}) => {
    const e = { type, target, preventDefault() { this.defaultPrevented = true; }, stopPropagation() { this.stopped = true; }, ...more };
    for (let el = target; el && !e.stopped; el = el.parent) for (const fn of el.on[type] || []) await fn(e);
    await settle();
    return e;
  };
  const $ = (sel) => { const e = document.querySelector(sel); assert.ok(e, `${sel} is on the page`); return e; };
  const p = {
    window, document, history, calls, toasts, went, timers, asked, stored, $, fire, confirm: true,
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
const TAGS = /^(div|span|a|b|p|h1|h2|h3|h4|h5|h6|table|thead|tbody|tr|th|td|button|select|option|datalist|input|label|textarea|form|details|summary|aside|header|section|article|nav|svg|path|circle|polyline|line|rect|pre|code|strong|em|ul|ol|li|br|hr|blockquote)$/;
function inert({ document }) {
  for (const e of document.body.all()) {
    assert.match(e.tag, TAGS, 'an element came out of the text');
    for (const [k, v] of Object.entries(e.attrs)) {
      assert.doesNotMatch(k, /^on/i, `${k} came out of the text`);
      if (k === 'href') assert.match(v, /^(https?:\/\/|\/findings\/\d+$)/);
      if (k === 'data-sev') assert.match(v, /^(critical|high|medium|low|info|)$/);
      if (k === 'data-stage') assert.match(v, /^(not_reviewed|reportable|reported|not_reportable)$/);
    }
  }
}

const EVIL = '"><img src=x onerror=alert(1)><script>alert(2)</script>';
const HOSTILE = {
  ...finding(), title: EVIL, host: EVIL, program: EVIL, platform: EVIL, severity: EVIL, status: 'discovered', scan_id: EVIL, matched_at: EVIL,
  notes: `${EVIL} [x](javascript:alert(3)) <a href="javascript:alert(4)">y</a>`, evidence: JSON.stringify({ request: EVIL, response: EVIL }),
  report_ref: 'javascript:alert(5)', collab: { collaborators: [{ name: EVIL, split: 10 }], platform_status: EVIL }, ai: { verdict: EVIL, severity: EVIL },
};

test('hostile text stays text in the list, the opened finding, its report, comments, dialogs and Collabs', async () => {
  const p = await page({ items: [{ ...HOSTILE }], comments: [{ id: 1, author: EVIL, body: EVIL, created_at: 1 }], collabs: { total: 1, people: [{ name: EVIL, findings: 1 }], findings: [HOSTILE] },
    answers: { 'POST /api/findings/bulk-add': { total: 1, rows: [{ title: EVIL, host: EVIL }, { title: EVIL, error: EVIL }] } } });
  inert(p);
  assert.match(p.text('.fx-c-title a'), /<img src=x onerror=alert\(1\)>/);
  await p.click('.fx-c-host');
  await p.click('[data-fx-row="5"]');
  inert(p);
  assert.match(p.text('#fx-report'), /\[x\]\(javascript:alert\(3\)\)/);
  assert.match(p.text('#fx-comments'), /<script>/);
  assert.equal(p.$$('#fx-ref-open a').length, 0);
  await p.click('[data-fx="edit"]');
  inert(p);
  await p.type('#fx-editor', `# ${EVIL}\n- ${EVIL}\n> ${EVIL}\n\n| ${EVIL} | b |\n|---|---|\n| ${EVIL} | c |\n\n\`\`\`${EVIL}\n${EVIL}\n\`\`\`\n![${EVIL}](https://example.com/${EVIL})\n[a](data:text/html,x)`);
  await p.click('[data-fx="save"]');
  assert.ok(p.$$('.fx-md table').length && p.$$('.fx-md li').length);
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
});

test('the row and the tab agree on the status, as the server counts it', async () => {
  const status = async (f) => { const p = await page({ items: [finding(f)] }); return [p.$('.fx-c-status .fx-pill').dataset.stage, p.$('.fx-c-status .fx-pill').kids[0]].join(' '); };
  assert.equal(await status({}), 'not_reviewed New');
  assert.equal(await status({ ai: { verdict: 'needs_manual_review' } }), 'not_reviewed New');
  assert.equal(await status({ ai: { verdict: 'likely' } }), 'reportable Reportable');
  assert.equal(await status({ ai: { reportable: true } }), 'reportable Reportable');
  assert.equal(await status({ ai: { verdict: 'likely', reportable: true, human_verdict: 'not_reviewed' } }), 'not_reviewed New');
  assert.equal(await status({ ai: { verdict: 'true_positive', human_verdict: 'false_positive' } }), 'not_reportable Not reportable');
  assert.equal(await status({ status: 'drafted', ai: { verdict: 'false_positive' } }), 'reportable Reportable');
  assert.equal(await status({ status: 'rejected' }), 'not_reportable Not reportable');
  assert.equal(await status({ status: 'fixed' }), 'not_reportable Not reportable');
  assert.equal(await status({ status: 'submitted', ai: { human_verdict: 'false_positive' } }), 'reported Reported');
  assert.equal(await status({ status: 'submitted', collab: { platform_status: 'submitted' } }), 'reported Reported');
  assert.equal(await status({ status: 'submitted', collab: { platform_status: 'triaged' } }), 'reported Triaged');
  assert.equal(await status({ status: 'dup' }), 'reported Duplicate');
});

test('a row shows severity, program, report link and age; a report id is only text', async () => {
  const p = await page({ items: [
    finding({ severity: 'low', ai: { severity: 'High' }, report_ref: 'https://hackerone.com/reports/1', first_seen: Date.now() / 1000 - 7200 }),
    finding({ id: 6, severity: 'weird', platform: 'other', report_ref: 'YWH-PGM1-2', first_seen: 1700000000 }),
  ] });
  assert.deepEqual(p.$$('.fx-c-severity .fx-pill').map((e) => `${e.dataset.sev} ${e.kids[0]}`), ['high High', ' Not set']);
  assert.deepEqual(p.$$('td.fx-c-program').map((e) => e.textContent), ['h1 acme', 'acme']);
  assert.deepEqual(p.$$('td.fx-c-report').map((e) => e.textContent.trim()), ['Open', 'YWH-PGM1-2']);
  assert.equal(p.$('td.fx-c-report a').attrs.rel, 'noopener noreferrer');
  assert.equal(p.$('.fx-c-title a').attrs.title, 'IDOR in orders');
  assert.equal(p.$('td.fx-c-added').textContent, '2h ago');
  assert.match(p.$$('td.fx-c-added')[1].textContent, /2023/);
});

test('tabs show their counts and choose what is asked for', async () => {
  const p = await page();
  assert.deepEqual(p.$$('[data-fx-tab]').map((e) => e.textContent.replace(/(\D)(\d)/, '$1 $2')), ['New 9', 'Reportable 4', `Reported ${(1200).toLocaleString()}`, 'Not reportable 7', 'All 15', 'Submissions 140', 'Collabs 3']);
  assert.deepEqual(p.lists().at(-1), { limit: '50', offset: '0', sort: '-added', facets: '1', stage: 'not_reviewed' });
  await p.click('[data-fx-tab="reported"]');
  assert.equal(p.lists().at(-1).stage, 'reported');
  await p.click('[data-fx-tab=""]');
  assert.equal('stage' in p.lists().at(-1), false);
  await p.click('[data-fx-tab="submissions"]');
  assert.match(p.text('#fx-results'), /Submissions here/);
  assert.ok(p.$('#fx-bar').hidden && p.$('#fx-pager').hidden);
});

test('search, severity, program, sorting, pages and page size reach the server and start at page one', async () => {
  const p = await page({ items: Array.from({ length: 60 }, (_, i) => finding({ id: i + 1 })) });
  await p.type('#fx-search', ' two words ');
  assert.equal(p.timers.at(-1).ms, 250);
  await p.timers.at(-1).fn();
  assert.equal(p.lists().at(-1).q, 'two words');
  await p.pick('#fx-severity', 'high');
  await p.pick('#fx-program', 'ywh|acme shop');
  const { q, severity, platform, program } = p.lists().at(-1);
  assert.deepEqual([q, severity, platform, program], ['two words', 'high', 'ywh', 'acme shop']);
  await p.pick('#fx-program', '__none__');
  assert.deepEqual([p.lists().at(-1).program, p.lists().at(-1).platform], ['__none__', undefined]);
  for (const [key, want] of [['severity', '-severity'], ['severity', 'severity'], ['title', 'title'], ['title', '-title'], ['added', '-added']]) {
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
  const none = { findings: [], total: 0, facets: { total: 0, stages: {} } };
  const first = 'GET /api/findings?limit=50&offset=0&sort=-added&facets=1&stage=not_reviewed';
  assert.match((await page({ answers: { [first]: none } })).text('#fx-results'), /^No findings yet\./);
  assert.equal((await page({ answers: { [first]: { ...none, facets: FACETS } } })).text('#fx-results'), 'No new findings.');
  const p = await page({ answers: { [first]: new Error('database is locked'), [`${first}&severity=low`]: { ...none, facets: FACETS } } });
  assert.equal(p.text('#fx-results'), 'The findings could not be loaded: database is locked. Try again');
  await p.pick('#fx-severity', 'low');
  assert.equal(p.text('#fx-results'), 'No finding matches. Clear filters');
  await p.click('[data-fx="clear"]');
  assert.equal(p.$('#fx-severity').value, '');
});

test('a status or severity picked on a pill is saved, and a refusal is said in plain words', async () => {
  const p = await page({ items: [finding(), finding({ id: 6 })] });
  await p.pick('[data-fx-row="5"] [data-fx-set="severity"]', 'low');
  assert.deepEqual(p.sent('PATCH'), [['PATCH /api/findings/5', { severity: 'low' }]]);
  assert.equal(p.$('[data-fx-row="5"] .fx-c-severity .fx-pill').dataset.sev, 'low');
  await p.pick('[data-fx-row="5"] [data-fx-set="status"]', 'reported');
  assert.deepEqual(p.sent('POST'), [['POST /api/findings/5/stage', { stage: 'reported' }]]);
  assert.equal(p.toasts.at(-1), 'success | Moved to Reported');

  const refused = 'PoC required: high severity needs evidence';
  const no = await page({ answers: { 'POST /api/findings/5/stage': { finding: finding(), warnings: [`status: ${refused}`] }, 'PATCH /api/findings/5': new Error(refused) } });
  await no.pick('[data-fx-set="status"]', 'reportable');
  assert.equal(no.toasts.at(-1), 'error | Not changed | Reportable, High and Critical need proof: write what you found in the report and save it.');
  await no.pick('[data-fx-set="severity"]', 'high');
  assert.equal(no.toasts.at(-1), 'error | Not saved | Reportable, High and Critical need proof: write what you found in the report and save it.');
  assert.equal(no.$('[data-fx-set="severity"]').value, 'medium');
});

// slowly is an answer that comes when the test says so.
const slowly = () => { const waiting = []; return { waiting, answer: (body) => new Promise((go) => waiting.push((a) => { go(a || { finding: finding(body.stage ? { status: STATUS[body.stage] } : body) }); return settle(); })) }; };

test('two quick changes go out one after the other, and what is typed meanwhile stays', async () => {
  const { waiting, answer } = slowly();
  const p = await page({ at: '/findings/5', answers: { 'POST /api/findings/5/stage': answer, 'PATCH /api/findings/5': answer } });
  await p.pick('#fx-p-status select', 'not_reportable');
  await p.pick('#fx-p-status select', 'reported');
  assert.equal(p.sent('POST').length, 1);
  await waiting[0]();
  await waiting[1]();
  assert.deepEqual(p.sent('POST').map((c) => c[1].stage), ['not_reportable', 'reported']);
  assert.equal(p.$('#fx-p-status .fx-pill').dataset.stage, 'reported');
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
  const answers = { 'GET /api/findings?limit=50&offset=0&sort=-added&facets=1&stage=not_reviewed': rows('low') };
  const p = await page({ answers });
  answers[Object.keys(answers)[0]] = answer;
  await p.click('[data-fx-tab="not_reviewed"]');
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
  await waiting[0]({ source: 'ai', report_md: '# Of five' });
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
  await p.pick('[data-fx-bulk]', 'not_reportable');
  assert.deepEqual(p.sent('POST').map((c) => c[0]), ['POST /api/findings/5/stage', 'POST /api/findings/7/stage']);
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
  await p.click('[data-fx-row="5"] .fx-c-host');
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
  assert.deepEqual(gone.went, ['replace /findings']);
  const deleted = await page({ answers: { 'GET /api/findings/5': new Error('finding not found') } });
  await deleted.click('[data-fx-row="5"]');
  assert.equal(deleted.lists().length, 2); // the list is loaded again, without it
  const p = await page();
  await p.window.FindingsPage.focusProgram('ywh', 'acme shop');
  await settle();
  assert.deepEqual([p.lists().at(-1).platform, p.lists().at(-1).program, p.lists().at(-1).stage], ['ywh', 'acme shop', undefined]);
  await p.window.FindingsPage.focusTarget('example.com');
  await settle();
  assert.deepEqual([p.lists().at(-1).target, p.lists().at(-1).program], ['example.com', undefined]);
  assert.equal(p.text('#fx-scope'), 'example.com');
  assert.equal(p.$('#fx-scope').title, 'Remove the filter: example.com');
  await p.click('#fx-scope');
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
  assert.equal(await shows({ module: 'platform-report', status: 'submitted', notes: 'Platform state: triaged · Bounty: 1500.00 USD · Program: Acme', evidence: '{"bounty_total":1500}' }), 'ReportEditWrite report Platform state: triaged · Program: Acme');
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

test('Write report shows the text the server wrote; without an AI what was found stays', async () => {
  const p = await page({ at: '/findings/5', answers: { 'POST /api/findings/5/report': { report_md: '# Written', source: 'ai' } } });
  await p.click('[data-fx="write"]');
  assert.equal(p.text('.fx-md h4'), 'Written');
  const no = await page({ at: '/findings/5', items: [finding({ notes: 'Seen by hand' })], answers: { 'POST /api/findings/5/report': { report_md: '## Title\n[NOT PROVIDED]', source: 'scaffold' } } });
  await no.click('[data-fx="write"]');
  assert.deepEqual(no.sent('PATCH')[0][1], { report_md: '' });
  assert.equal(no.text('.fx-md'), 'Seen by hand');
  assert.match(no.toasts.at(-1), /^error \| No report written \| The AI did not answer\./);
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

test('the menu of a finding: Discord, its scan or hunt, sharing and deleting', async () => {
  const p = await page({ at: '/findings/5', items: [finding({ scan_id: 's1', collab: { collaborators: [{ name: 'mia', split: 40 }] } })], answers: { 'POST /api/findings/5/notify': new Error('no findings webhook configured') } });
  assert.deepEqual(p.$$('#fx-panel .eg-menu-item').map((e) => e.textContent), ['Open scan', 'Share with a collaborator', 'Delete']);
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
  assert.equal(hunt.$$('#fx-panel .eg-menu-item')[0].textContent, 'Open in hunt');
  assert.doesNotMatch(hunt.text('#fx-report'), /Open in AutoAR Hunt/);
  await hunt.click('[data-fx="hunt"]');
  assert.equal(hunt.went.at(-1), 'hunt /function/findings/detail/?id=12');
  const odd = await page({ at: '/findings/5', items: [finding({ notes: notes.replace('/hunts/function', '//evil.example/function') })] });
  assert.deepEqual(odd.$$('#fx-panel .eg-menu-item').map((e) => e.textContent), ['Share with a collaborator', 'Delete']);
});

test('Add finding, Import scan, Bulk add and Sync reports send what was filled in', async () => {
  let refuse = true;
  const p = await page({ answers: {
    'POST /api/findings': () => (refuse ? new Error('PoC required: high severity') : {}),
    'POST /api/findings/bulk-add': (b) => (b.dry_run ? { total: 3, duplicates: 1, errors: 1, rows: [{ title: 'One', severity: 'low', host: 'a.example.com', program: 'acme', platform: 'h1' }, { title: 'Two', duplicate_of: 4 }, { title: 'Three', error: 'no title' }] } : { created: 1 }),
    'POST /api/findings/sync-reports': { total: { created: 2, updated: 5 } },
  } });
  await p.click('[data-fx="add"]');
  assert.ok(p.$('#view-findings').inert);
  p.fill({ title: ' SSRF ', host: 'https://app.example.com/x', program: 'h1 acme', severity: 'high', text: 'What I saw' });
  await p.submit();
  assert.equal(p.text('.ff-err'), 'Reportable, High and Critical need proof: write what you found in the report and save it.');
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
  assert.equal(p.text('#fx-scope'), 'Scan scan-1');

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
  assert.equal(p.toasts.at(-1), 'success | Reports synced | 2 new, 5 updated');
  assert.equal(p.lists().at(-1).stage, 'reported');
});

test('Collabs lists who shares what, can be narrowed to one person and sets the platform status', async () => {
  const shared = (id, mates, more = {}) => finding({ id, collab: { collaborators: mates, platform_status: 'triaged', bounty: 900, ...more } });
  const p = await page({ collabs: { total: 2, people: [{ name: 'You', findings: 2, earned: 900 }, { name: 'Mia', findings: 2 }, { name: 'noor', findings: 1 }],
    findings: [shared(5, [{ name: 'mia', split: 40 }]), shared(6, [{ name: 'mia', split: 20 }, { name: 'noor', split: 30 }])] } });
  await p.click('[data-fx-tab="collabs"]');
  assert.deepEqual(p.$$('td.fx-c-share').map((e) => e.textContent), ['60%', '50%']);
  assert.deepEqual(p.$$('[data-fx-mate] option').map((e) => e.textContent), ['Everyone', 'Mia (2)', 'noor (1)']);
  assert.doesNotMatch(p.text('#fx-results'), /900|bounty/i);
  await p.pick('[data-fx-mate]', 'noor');
  assert.equal(p.$$('[data-fx-row]').length, 1);
  await p.pick('[data-fx-answer="6"]', 'resolved');
  assert.deepEqual(p.sent('POST')[0], ['POST /api/findings/6/collab', { platform_status: 'resolved' }]);
});

test('the page has the few things that were asked for and none of the old ones', async () => {
  const all = finding({ ai: { verdict: 'likely', confidence: 90, reason: 'because', model: 'm', provider: 'p' }, validation: { verdict: 'confirmed' }, cve: 'CVE-2026-1', cvss: 8, source: 'scan:s1', owner: 'mia',
    poc_ref: 'https://poc.example.com', remind_at: 1766361600, last_seen: 1766361600, report_md: 'Text', scan_id: 's1', module: 'nuclei', template_id: 't', collab: { bounty: 900 } });
  const p = await page({ at: '/findings/5', items: [all] });
  assert.deepEqual(p.$$('.fx-tbl .eg-th').map((e) => e.textContent.replace(/[↓↑]/, '')), ['', 'Finding', 'Host', 'Severity', 'Status', 'Program', 'Report link', 'Added']);
  assert.deepEqual(p.$$('#fx-panel h3').map((e) => e.textContent), ['Report', 'Comments']);
  assert.deepEqual(p.$$('.fx-fields span').map((e) => e.textContent).filter((t) => /^[A-Z][a-z]+( link)?$/.test(t)), ['Status', 'Severity', 'Program', 'Host', 'Report link']);
  assert.deepEqual(p.$$('#fx-panel button').map((e) => e.textContent).filter(Boolean), ['Send to Discord', 'Open scan', 'Share with a collaborator', 'Delete', 'Copy', 'Edit', 'Comment']);
  const words = /\b(submit\b|agent|validat|AI\b|verdict|evidence|traffic|track|source|reference|model|re-?check|remind|owner|PoC|seen|CVE|CVSS|fix PR|bounty|confidence)/i;
  assert.doesNotMatch(p.$('#view-findings').textContent.replace('Submissions', ''), words);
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
  assert.deepEqual(goes('/tasks', true, 'findings'), ['findings', '/findings']);
  assert.deepEqual(goes('/scans/s1', false, 'findings'), ['findings', '/findings'], 'a click while the start still loads a scan');
});
