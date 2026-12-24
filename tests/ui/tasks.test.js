// Tasks: one table of the to-dos and of the programs you hunt (engagements: a card
// joined with what the agents tested, noticed and proved), with cells you edit in
// place, a line to add a task, views and a board. A row opens a page in a side
// panel: its fields at the side, the rest in tabs. The page escapes everything it draws.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui');
const read = (rel) => fs.readFileSync(path.join(uiDir, rel), 'utf8');

function load() {
  const window = {};
  const document = { getElementById: () => null };
  const ctx = { window, document, console, setTimeout, clearTimeout, URL, URLSearchParams, Map, Set };
  vm.runInNewContext(read('pages/html-escape.js'), ctx);
  window.esc = window.HtmlEscapePage.esc;
  vm.runInNewContext(read('pages/tasks.js'), ctx);
  return window.TasksPage;
}

const plain = (v) => JSON.parse(JSON.stringify(v)); // values from the page's realm

const card = (extra) => ({
  id: 'k1', kind: 'engagement', name: 'Acme', platform: 'h1', status: 'in_progress', priority: 'normal',
  checklist: [{ id: 's1', text: 'Map the app', done: true }, { id: 's2', text: 'IDOR on /api/orders', done: false }],
  entries: [], findings: [], tags: [], ...(extra || {}),
});

const rows = [
  { key: 'k1', platform: 'h1', program: 'acme', name: 'Acme', card: card(), cells: 5, hosts: 2,
    by_result: { clean: 2, finding: 1, partial: 1, blocked: 1 }, blocked: { 'second-account': 1 }, accounts: 2, activity_at: 30 },
  { key: 'ywh|beta', platform: 'ywh', program: 'beta', name: 'beta', card: null, cells: 1, hosts: 1,
    by_result: { retry: 1 }, activity_at: 20 },
  { key: 'k3', platform: 'bc', program: 'gamma', name: 'Gamma corp', card: card({ id: 'k3', name: 'Gamma corp', status: 'done', tags: ['web'] }),
    cells: 0, hosts: 0, by_result: {}, activity_at: 10 },
];

test('a row counts its checklist and what the agents tested', () => {
  const { testedCounts, checklistCounts, statusOf } = load();
  assert.deepEqual(plain(testedCounts(rows[0])), { done: 3, open: 1, blocked: 1, skipped: 0, total: 5 });
  assert.deepEqual(plain(checklistCounts(rows[0].card)), { done: 1, total: 2 });
  assert.deepEqual(plain(checklistCounts(null)), { done: 0, total: 0 });
  assert.equal(statusOf(rows[0]), 'in_progress');
  assert.equal(statusOf(rows[1]), 'not_started', 'a program with no card yet is simply not started');
});

test('blocked tests are counted by what they wait on', () => {
  const { blockedOf } = load();
  assert.deepEqual(plain(blockedOf(rows[0])), [{ reason: 'second-account', n: 1 }]);
  const old = { by_result: { blocked: 5 }, blocked: { waf: 1, mfa: 3 } };
  assert.deepEqual(plain(blockedOf(old)), [{ reason: 'mfa', n: 3 }, { reason: '', n: 1 }, { reason: 'waf', n: 1 }], 'blocked before reasons existed: no reason');
  assert.deepEqual(plain(blockedOf(rows[2])), []);
});

test('rows filter by status, platform and search', () => {
  const { filterRows } = load();
  const keys = (f) => filterRows(rows, f).map((r) => r.key);
  assert.deepEqual(keys({}), ['k1', 'ywh|beta'], 'not done by default');
  assert.deepEqual(keys({ status: 'all' }), ['k1', 'ywh|beta', 'k3']);
  assert.deepEqual(keys({ status: 'done' }), ['k3']);
  assert.deepEqual(keys({ status: 'not_started' }), ['ywh|beta']);
  assert.deepEqual(keys({ status: 'all', needs: true }), ['k1'], 'Blocked only');
  assert.deepEqual(keys({ status: 'all', platform: 'ywh' }), ['ywh|beta']);
  assert.deepEqual(keys({ status: 'all', q: 'WEB' }), ['k3'], 'tags are searched');
  assert.deepEqual(keys({ status: 'all', q: 'yeswehack' }), ['ywh|beta'], 'platform names are searched');
});

test('the checklist lists the agents\' tests open work first', () => {
  const { cellsOf } = load();
  const map = { hosts: [
    { host: 'a.acme.com', cells: [{ id: 1, class: 'xss', result: 'clean', updated_at: 5 }, { id: 2, class: 'idor', result: 'blocked', updated_at: 1 }] },
    { host: 'b.acme.com', cells: [{ id: 3, class: 'sqli', result: 'retry', updated_at: 2 }, { id: 4, class: 'ssrf', result: 'partial', updated_at: 3 }] },
  ] };
  const out = plain(cellsOf(map));
  assert.deepEqual(out.map((c) => c.result), ['blocked', 'retry', 'partial', 'clean']);
  assert.equal(out[0].host, 'a.acme.com');
});

test('the hand-off tells an agent how to continue from the checklist', () => {
  const { agentHandoff } = load();
  const text = agentHandoff(rows[0], 'https://asm.example.com');
  assert.match(text, /Engagement id: k1/);
  for (const a of ['get', 'record', 'observe', 'check']) assert.match(text, new RegExp(`tasks action=${a} id=k1`));
  assert.match(text, /action=fact id=k1/);
  assert.match(text, /action=add_step/);
  assert.doesNotMatch(text, /(engagements|coverage) action=/, 'their old names');
  assert.match(text, /https:\/\/asm\.example\.com\/tasks\?e=k1/);
  // A program with no card yet is handed off by platform|program.
  assert.match(agentHandoff(rows[1], ''), /tasks action=get id=ywh\|beta/);
  const todo = agentHandoff({ key: 't1', name: 'Renew VPS', platform: '', program: '', card: card({ id: 't1', kind: 'task' }) }, '');
  assert.match(todo, /tasks action=get id=t1/);
  assert.doesNotMatch(todo, /observe|record/, 'a to-do has no target');
});

test('a row is one table line with cells you change in place, and it escapes what it shows', () => {
  const { rowHTML } = load();
  const evil = { ...rows[0], name: '<img src=x onerror=alert(1)>', program: '"><svg onload=alert(1)>' };
  const html = rowHTML(evil);
  assert.doesNotMatch(html, /<img|<svg/);
  assert.match(html, /&lt;img/);
  assert.match(html, /data-eg="open" data-key="k1"/);
  assert.match(html, /<select data-eg-field="status" data-key="k1">/);
  assert.match(html, /<select data-eg-field="priority" data-key="k1">/);
  assert.match(html, />1\/2</, 'checklist progress');
  assert.match(html, /HackerOne/);
  assert.match(html, /2nd account <b>1<\/b>/, 'Blocked on says why');
  assert.match(html, /<span class="cv-sr"> done \(clean or finding\)/, 'the dots say what they count');
  const nocard = rowHTML(rows[1]);
  assert.doesNotMatch(nocard, /No card/i);
  assert.match(nocard, /data-s="not_started"/);
});

test('views set the filters, sort, grouping and layout', () => {
  const page = load();
  page.applyView('needs');
  assert.equal(page._state.needs, true);
  assert.equal(page._state.sort.key, 'blocked');
  page.applyView('board');
  assert.equal(page._state.layout, 'board');
  assert.equal(page._state.status, 'all');
  page.applyView('nope');
  assert.equal(page._state.view, 'active');
  assert.equal(page._state.layout, 'table');
  const keys = (rs) => rs.map((r) => r.key);
  assert.deepEqual(keys(page.sortRows(rows, { key: 'name', dir: 'asc' })), ['k1', 'ywh|beta', 'k3']);
  assert.deepEqual(keys(page.sortRows(rows, { key: 'blocked', dir: 'desc' }))[0], 'k1');
  assert.deepEqual(plain(page.groupRows(rows, 'platform').map((g) => g.label)), ['Bugcrowd', 'HackerOne', 'YesWeHack']);
  const st = plain(page.groupRows(rows, 'status').map((g) => [g.key, g.rows.length]));
  assert.deepEqual(st, [['not_started', 1], ['in_progress', 1], ['on_hold', 0], ['done', 1]]);
  assert.match(page.boardHTML(rows), /data-drop="done"/);
});

test('an engagement opens as a page: its fields at the side, the rest in tabs', () => {
  const page = load();
  page._state.peek = 'k1';
  const full = card({ entries: [{ id: 'n1', kind: 'note', text: '<b>hi</b>', at: '2026-12-01T00:00:00Z' }],
    checklist: [{ id: 's1', text: 'Map the app', done: true }, { id: 's2', text: '<i>IDOR</i>', done: false, status: 'blocked', priority: 'high', who: 'claude', note: 'needs 2nd org', finding_ids: [7] }] });
  const row = { ...rows[0], card: plain(page.summaryOf(full)) };
  assert.match(page.peekHTML(row), /Loading the steps/, 'the whole card loads when the panel opens');
  assert.match(page.peekHTML(row), /Loading the blocked tests/);
  page._state.cards.k1 = full;
  page._state.maps.k1 = { summary: { hosts: 1, tested_hosts: 1 }, hosts: [{ host: 'a.acme.com', cells: [
    { id: 9, class: 'idor', area: '/api/orders', result: 'blocked', reason: 'second-account', detail: 'needs a <b>second</b> account', updated_at: 5 },
    { id: 10, class: 'xss', result: 'clean', updated_at: 4 }] }] };
  const html = page.peekHTML(row);
  assert.deepEqual(plain(page.tabsOf(row).map((t) => t.name)), ['Overview', 'Tests', 'Observations and facts', 'Findings', 'Hosts']);
  assert.match(html, /role="tab" class="eg-vtab on" aria-selected="true" data-eg="tab" data-t="overview"/);
  for (const t of ['Needs you', 'Steps', 'Notes']) assert.match(html, new RegExp(`<h3>${t}`));
  assert.doesNotMatch(html, /<details|<summary/, 'nothing to fold open');
  assert.match(html, /data-eg-field="name" data-key="k1"/, 'the title is editable');
  assert.match(html, /<aside class="eg-props"[^]*data-eg-field="due_date"[^]*2 saved[^]*data-eg="copy-id"[^]*<\/aside>/, 'the fields stand at the side');
  assert.match(html, /Needs a 2nd account/);
  assert.match(html, /data-eg="resolve" data-id="9"/);
  assert.match(html, /data-eg="skip" data-id="9"/);
  assert.match(html, /data-eg="tick" data-id="k1" data-item="s1"[^>]* checked/);
  assert.match(html, /data-step-field="status" data-id="k1" data-item="s2"/);
  assert.match(html, /data-s="blocked"/);
  assert.match(html, /value="needs 2nd org"/);
  assert.match(html, /data-eg="step-findings" data-id="k1" data-item="s2" data-ids="7"/);
  assert.match(html, /data-eg-form="step"/);
  assert.match(html, /data-eg="handoff"/);
  assert.doesNotMatch(html, /<b>hi<\/b>|<i>IDOR<\/i>|<b>second<\/b>/);
  // The other tabs: one at a time.
  page._state.tab = 'tests';
  const tests = page.peekHTML(row);
  assert.match(tests, /data-eg="record"/);
  assert.match(tests, /data-eg="resolve" data-id="9"/);
  assert.doesNotMatch(tests, /data-eg-form="step"|data-eg-form="note"/);
  page._state.tab = 'facts';
  assert.match(page.peekHTML(row), /<h3>Observations[^]*<h3>Facts/);
  page._state.tab = 'hosts';
  assert.match(page.peekHTML(row), /a\.acme\.com/);
});

test('the list carries summaries: counts in place of the checklist, notes and findings', () => {
  const page = load();
  const full = card({ entries: [{ id: 'n1', kind: 'note', text: 'x', at: '2026-12-01T00:00:00Z' }, { id: 'e1', kind: 'event', text: 'y', at: '2026-12-01T00:00:00Z' }],
    findings: [{ id: 7, title: 't', severity: 'high' }], updated_at: '2026-12-02T00:00:00Z' });
  const sum = plain(page.summaryOf(full));
  assert.equal(sum.checklist_done, 1);
  assert.equal(sum.checklist_total, 2);
  assert.equal(sum.notes, 1);
  assert.equal(sum.findings_count, 1);
  assert.equal(sum.checklist, undefined);
  assert.equal(sum.entries, undefined);
  assert.deepEqual(plain(page.checklistCounts(sum)), { done: 1, total: 2 });
  assert.match(page.rowHTML({ ...rows[0], card: sum }), />1\/2</);
});

test('a refresh reloads an open row only where its summary changed', () => {
  const page = load();
  const row = { ...rows[0], card: { id: 'k1', updated_at: 'B', checklist_done: 0, checklist_total: 0 }, coverage_at: 50 };
  assert.deepEqual(plain(page.staleParts(row)), { card: true, map: true, facts: false }, 'nothing loaded yet; it has no observations or facts');
  page._state.cards.k1 = { id: 'k1', updated_at: 'B' };
  page._state.maps.k1 = { hosts: [] };
  page._state.mapAt.k1 = 50;
  assert.deepEqual(plain(page.staleParts(row)), { card: false, map: false, facts: false }, 'unchanged: no request');
  assert.deepEqual(plain(page.staleParts({ ...row, card: { ...row.card, updated_at: 'C' }, coverage_at: 60 })), { card: true, map: true, facts: false });
  assert.deepEqual(plain(page.staleParts({ ...rows[1], coverage_at: 1 })), { card: false, map: true, facts: false }, 'no card to load');
  const known = { ...row, observations: 1, facts: 0, facts_at: 9 };
  assert.equal(page.staleParts(known).facts, true, 'not loaded yet');
  page._state.facts.k1 = [{ id: 1, kind: 'observation', text: 'x' }];
  page._state.factsAt.k1 = '9/1/0';
  assert.equal(page.staleParts(known).facts, false);
  assert.equal(page.staleParts({ ...known, observations: 0, facts: 1 }).facts, true, 'proven within the same second');
});

test('Remove says what it deletes and what stays', () => {
  const page = load();
  const both = page.removeText(rows[0]);
  assert.match(both, /^Remove Acme\?\n/);
  assert.match(both, /This deletes 2 steps and 0 notes, and the 5 tests the agents recorded on acme\./);
  assert.match(both, /Findings stay/);
  assert.match(page.removeText(rows[1]), /This deletes the 1 test the agents recorded on beta\./);
  assert.match(page.removeText({ ...rows[0], observations: 1, facts: 2 }), /Findings stay, and so do its 1 observation and 2 facts/, 'they belong to the program');
  assert.match(page.removeText({ ...rows[0], program: '', cells: 0, facts: 2 }), /This deletes 2 steps and 0 notes, and its 2 facts\. Findings stay\./);
  page._state.peek = 'k1';
  assert.match(page.peekHTML(rows[0]), /data-eg="remove" data-key="k1"/);
});

test('an engagement without dates shows none: Safari fills an empty field with today', () => {
  const page = load();
  page._state.peek = 'k1';
  const dates = (card) => {
    const html = page.peekHTML({ ...rows[0], card: { ...rows[0].card, ...card } });
    return [...html.matchAll(/<input type="date" class="([^"]*)"[^>]*value="([^"]*)"/g)].map((m) => [m[1], m[2]]);
  };
  assert.deepEqual(dates({ due_date: '', start_date: '2026-12-01' }), [['eg-datein tk-due-empty', ''], ['eg-datein', '2026-12-01']]);
  assert.match(read('styles.css'), /\.eg-datein\.tk-due-empty:not\(:focus\):not\(:hover\) \{ color: transparent; \}/);
});

test('the open panel can take the focus again after a redraw, so Escape closes it', () => {
  const page = load();
  page._state.peek = 'k1';
  assert.match(page.peekHTML(rows[0]), /class="eg-peek" tabindex="-1"/);
});

test('a toast says what happened, in the colour of the outcome', async () => {
  const toasts = [];
  const on = {};
  const el = { dataset: {}, innerHTML: '', contains: () => false, querySelector: () => null, querySelectorAll: () => [], addEventListener: (ev, fn) => { on[ev] = fn; } };
  const answers = [null, new Error('the server is away')];
  const window = {
    state: { view: 'tasks' }, showToast: (...a) => toasts.push(a), uiConfirm: async () => true,
    apiFetch: async () => ({ engagements: rows }),
    apiPost: async () => { const a = answers.shift(); if (a) throw a; return {}; },
  };
  const document = { hidden: false, getElementById: (id) => (id === 'view-tasks' ? el : null), addEventListener() {} };
  vm.runInNewContext(read('pages/tasks.js'), { window, document, console, setTimeout: () => 0, clearTimeout, URL, URLSearchParams, Map, Set,
    location: { origin: 'https://autoar.example', search: '', pathname: '/tasks' }, navigator: { clipboard: { writeText: async () => {} } } });
  await window.loadTasksPage();
  const press = (data) => {
    const b = { dataset: data, matches: () => false, closest: (s) => (s.includes('data-eg') ? b : null) };
    return on.click({ target: b, preventDefault() {}, stopPropagation() {} });
  };
  await press({ eg: 'remove', key: 'k1' });
  await press({ eg: 'remove', key: 'k3' });
  await press({ eg: 'copy-link', ref: 'k1' });
  assert.deepEqual(plain(toasts), [['success', 'Removed Acme'], ['error', 'the server is away'], ['success', 'Link copied']]);
});

test('the page has no program picker or matrix, and its rows are a table', () => {
  const js = read('pages/tasks.js');
  assert.doesNotMatch(js, /cv-program|matrixHTML|cv-matrix/);
  assert.match(js, /\/api\/engagements/);
  assert.match(js, /\/api\/engagements\/step\/check/, 'one step at a time, not the whole list');
  assert.match(js, /\/api\/engagements\/card\?id=/, 'the whole card loads when a row opens');
  assert.match(js, /\/api\/engagements\/step\/update/, 'step status, priority, who and note are edited in place');
  assert.match(js, /\/api\/engagements\/step\/move/, 'steps are dragged to reorder');
  assert.match(js, /\/api\/coverage\/cells\/\$\{[^}]+\}\/skip/, "Won't do");
  const css = read('styles.css');
  assert.match(css, /\.eg-tbl \{/);
  assert.match(css, /\.eg-namecell \{[^}]*position: sticky/);
  assert.match(css, /\.eg-peek \{/);
  assert.doesNotMatch(css + js, /eg-sec|<details/, 'nothing on it folds');
  assert.match(css, /\.cv-r-skipped/);
});

test('Tasks is one member-visible page, and the addresses of the pages it replaced lead to it', () => {
  const html = read('index.html');
  assert.match(html, /id="nav-tasks" data-label="Tasks"/);
  assert.match(html, /<div class="view" id="view-tasks">/);
  assert.match(html, /<script defer src="\/ui\/pages\/tasks\.js"><\/script>/);
  assert.doesNotMatch(html, /nav-engagements|nav-coverage|view-engagements|view-coverage|pages\/(engagements|coverage)\.js/);
  assert.match(read('pages/polling.js'), /case 'tasks': window\.loadTasksPage\(\)/);
  assert.doesNotMatch(read('pages/dashboard-bootstrap.js'), /MEMBER_HIDDEN_VIEWS = \[[^\]]*'tasks'[^\]]*\]/);
  const window = { addEventListener() {} };
  const ctx = vm.createContext({ window, console, location: { pathname: '/' } });
  for (const f of ['app-config-state.js', 'router-core.js']) vm.runInContext(read(`pages/${f}`), ctx);
  assert.ok(window.AppConfigState.VIEWS.includes('tasks'));
  assert.deepEqual(['/tasks', '/engagements', '/coverage', '/ui/engagements'].map(window.viewForPath), Array(4).fill('tasks'));
  assert.equal(window.pathForView('tasks'), '/tasks');
});

test('observations and facts: listed apart, linked, and an observation becomes a fact', () => {
  const page = load();
  const row = { ...rows[0], observations: 1, facts: 1, facts_at: 5 };
  assert.match(page.factsHTML(row, 'fact'), /Loading/);
  page._state.facts.k1 = [
    { id: 4, kind: 'observation', text: 'The export takes <b>any</b> id, see #42 and https://example.com/a', host: 'api.example.com', finding_ids: [7], agent: 'model-a', updated_at: 5 },
    { id: 5, kind: 'fact', text: 'A member gets 200 on /admin/export', finding_ids: [], updated_at: 4 },
  ];
  const seen = page.factsHTML(row, 'observation');
  assert.match(seen, /The export takes &lt;b&gt;any&lt;\/b&gt; id, see <a href="\/findings\?id=42">#42<\/a> and <a href="https:\/\/example\.com\/a" target="_blank"/);
  assert.match(seen, /api\.example\.com<\/span> · <a href="\/findings\?id=7">#7<\/a> · model-a/);
  assert.match(seen, /data-eg="prove" data-fact="4"/);
  assert.match(seen, /data-eg="del-fact" data-fact="4" data-kind="observation"/);
  assert.match(seen, /data-eg-form="fact" data-kind="observation" data-key="k1"/);
  assert.doesNotMatch(seen, /admin\/export/);
  const proven = page.factsHTML(row, 'fact');
  assert.match(proven, /A member gets 200/);
  assert.doesNotMatch(proven, /data-eg="prove"|any/);
  assert.match(page.factsHTML(rows[0], 'fact'), /No facts yet/, 'nothing to load');
});

test('findings are linked and unlinked by number, and notes can go', () => {
  const page = load();
  const full = card({ findings: [{ id: 7, title: '<i>IDOR</i>', severity: 'high', host: 'a.example.com', stage: 'not_reportable' }, { id: 8, missing: true }],
    entries: [{ id: 'n1', kind: 'note', text: 'see #7', at: '2026-12-01T00:00:00Z' }, { id: 'e1', kind: 'event', text: 'Linked finding #7', at: '2026-12-01T00:00:00Z' }] });
  page._state.cards.k1 = full;
  const row = { ...rows[0], card: plain(page.summaryOf(full)) };
  const html = page.findingsHTML(row);
  assert.match(html, /<a class="eg-fx-title" href="\/findings\?id=7">&lt;i&gt;IDOR&lt;\/i&gt;<\/a>/);
  assert.match(html, /not reportable/);
  assert.match(html, /no longer exists/);
  assert.match(html, /data-eg="unlink" data-f="8"/);
  assert.match(html, /data-eg-form="link" data-key="k1"/);
  const notes = page.notesHTML(row);
  assert.match(notes, /see <a href="\/findings\?id=7">#7<\/a>/);
  assert.equal((notes.match(/data-eg="del-note"/g) || []).length, 1, 'what AutoAR wrote stays');
});

test('notes link http(s) URLs and #finding ids, and nothing else', () => {
  const { noteHTML } = load();
  const html = noteHTML('see https://x.test/a?b=1&c="2" and #42, not&#39; javascript:alert(1) <img src=x onerror=alert(1)>');
  assert.match(html, /<a href="https:\/\/x\.test\/a\?b=1&amp;c=" target="_blank" rel="noopener noreferrer">/);
  assert.match(html, /<a href="\/findings\?id=42">#42<\/a>/);
  assert.doesNotMatch(html, /<img/);
  assert.doesNotMatch(html, /href="javascript/);
  assert.equal((html.match(/<a /g) || []).length, 2);
  assert.match(noteHTML('(#7)'), /\(<a href="\/findings\?id=7">#7<\/a>\)/);
  assert.equal(noteHTML('issue#9'), 'issue#9');
});

test('plain tasks and engagements stand in one list, told apart by their type', () => {
  const page = load();
  const todo = { key: 't1', name: 'Renew VPS', platform: 'other', program: '', activity_at: 40,
    card: card({ id: 't1', kind: 'task', name: 'Renew VPS', due_date: '2020-01-02', checklist: [
      { id: 's1', text: 'CVE-2026-1 · Acme [LOW]', note: 'low severity · https://example.com/a?b=1&c="2"' }, { id: 's2', text: 'No link', note: 'just text' }] }) };
  const all = [...rows, todo];
  const keys = (f) => page.filterRows(all, { status: 'all', ...f }).map((r) => r.key);
  assert.deepEqual(keys({}), ['k1', 'ywh|beta', 'k3', 't1']);
  assert.deepEqual(keys({ kind: 'task' }), ['t1']);
  assert.deepEqual(keys({ kind: 'engagement' }), ['k1', 'ywh|beta', 'k3']);
  assert.deepEqual(plain(page.groupRows(all, 'kind').map((g) => [g.label, g.rows.length])), [['Engagements', 3], ['Tasks', 1]]);
  assert.match(page.rowHTML(todo), /class="eg-kind" data-k="task">Task</);
  assert.match(page.rowHTML(todo), /class="eg-due late"[^>]*>2 Jan</, 'a passed date is red beside the name');
  assert.match(page.rowHTML(rows[1]), /data-k="engagement">Engagement</, 'also a program that only agents tested');
  page._state.cards.t1 = todo.card;
  const html = page.peekHTML(todo);
  assert.deepEqual(plain(page.tabsOf(todo)), [], 'a task is one short page');
  for (const t of ['Steps', 'Notes', 'Findings']) assert.match(html, new RegExp(`<h3>${t}`));
  assert.doesNotMatch(html, /<h3>(Observations|Facts|Needs you)|data-eg-field="platform"|Test accounts|role="tab"/);
  // A link in a step note opens from the row, and only http(s) links do.
  assert.match(html, /class="tk-note-link" href="https:\/\/example\.com\/a\?b=1&amp;c=" target="_blank" rel="noopener noreferrer"/);
  assert.equal((html.match(/tk-note-link/g) || []).length, 1);
  assert.equal(page.noteLink('PoC: https://example.com/x).'), 'https://example.com/x');
  assert.equal(page.noteLink('javascript:alert(1)'), '');
});

test('a task is added from the list by its title, or with details, and views saved before keep their meaning', async () => {
  const page = load();
  page._state.rows = rows;
  assert.match(page.tableHTML(rows), /<form class="eg-quick" data-eg-form="quick" data-status=""/);
  assert.match(page.boardHTML(rows), /data-eg-form="quick" data-status="on_hold"/, 'under every column of the board');
  page._state.kind = 'engagement';
  assert.doesNotMatch(page.tableHTML(rows), /data-eg-form="quick"/, 'a new task would not be in this list');
  page._state.saved = [{ id: 'u1', name: 'Mine', todos: true, status: 'all', sort: { key: 'activity', dir: 'desc' } }, { id: 'u2', name: 'Old', todos: false, status: 'all', sort: { key: 'activity', dir: 'desc' } }];
  page.applyView('u1');
  assert.equal(page._state.kind, 'task');
  page.applyView('u2');
  assert.equal(page._state.kind, 'engagement');
  page.applyView('active');
  assert.equal(page._state.kind, 'all');

  // A task is added with a status that the view shows, or not from this view.
  page._state.status = 'on_hold';
  assert.match(page.tableHTML(rows), /data-eg-form="quick" data-status="on_hold"/);
  page._state.status = 'open';
  assert.match(page.tableHTML(rows), /data-eg-form="quick" data-status=""/);
  assert.match(page.boardHTML(rows), /data-eg-form="quick" data-status="not_started"/);
  assert.doesNotMatch(page.boardHTML(rows), /data-eg-form="quick" data-status="done"/);

  // The line in the table sends a plain task.
  const sent = [];
  const on = {};
  const el = { dataset: {}, innerHTML: '', contains: () => false, querySelector: () => null, querySelectorAll: () => [], addEventListener: (ev, fn) => { on[ev] = fn; } };
  const window = { state: { view: 'tasks' }, showToast() {}, apiFetch: async () => ({ engagements: rows }), apiPost: async (url, body) => { sent.push([url, plain(body)]); return { ok: true, task: card() }; } };
  const document = { hidden: false, getElementById: (id) => (id === 'view-tasks' ? el : null), addEventListener() {} };
  class FormData { constructor(f) { this.values = f.values; } get(k) { return this.values[k]; } }
  vm.runInNewContext(read('pages/tasks.js'), { window, document, console, FormData, setTimeout: () => 0, clearTimeout, URL, URLSearchParams, Map, Set,
    location: { origin: 'https://autoar.example', search: '', pathname: '/tasks' }, navigator: {} });
  await window.loadTasksPage();
  assert.match(el.innerHTML, /data-eg="new"[^]*New engagement[^]*data-eg="new-task"[^]*New task/);
  const field = { name: 'name', value: '  Renew the VPN ' };
  const form = { dataset: { egForm: 'quick', status: 'on_hold' }, get values() { return { name: field.value }; }, querySelectorAll: () => [field], closest(s) { return s.includes('eg-form') ? form : null; }, matches: () => true };
  await on.submit({ target: form, preventDefault() {} });
  assert.equal(field.value, '', 'free for the next one at once');
  await on.submit({ target: form, preventDefault() {} });
  assert.deepEqual(sent, [['/api/tasks', { kind: 'task', name: 'Renew the VPN', status: 'on_hold' }]], 'a second Enter sends nothing');
});

test('New engagement takes a program of the list and opens the one it already has', () => {
  const { mapPlatform, cardOnProgram } = load();
  assert.deepEqual(['HackerOne', 'bc', 'immunefi', ''].map(mapPlatform), ['h1', 'bc', 'other', 'other']);
  assert.equal(cardOnProgram(rows, 'h1', 'https://hackerone.com/Acme/?type=team').key, 'k1');
  assert.equal(cardOnProgram(rows, 'bc', 'https://hackerone.com/acme'), null, 'another platform');
  assert.equal(cardOnProgram(rows, 'ywh', 'https://yeswehack.com/programs/beta'), null, 'tested, but no card yet: it gets this one');
  assert.equal(cardOnProgram(rows, 'h1', ''), null);
  const js = read('pages/tasks.js');
  assert.match(js, /data-eg="new"/);
  assert.match(js, /\/api\/tasks\/programs\?q=/);
});

test('a test a hunt recorded opens that hunt', () => {
  const page = load();
  const src = read('pages/tasks.js');
  const window = { HuntEnginePage: {} };
  const ctx = { window, document: { getElementById: () => null }, console, setTimeout, clearTimeout, URL, URLSearchParams, Map, Set };
  vm.runInNewContext(read('pages/html-escape.js'), ctx);
  window.esc = window.HtmlEscapePage.esc;
  vm.runInNewContext(src, ctx);
  const cell = { id: 1, class: 'idor', area: '/api/orders/{id}', result: 'finding', agent: 'AutoAR Hunt', updated_at: 1 };
  const html = (p, session) => p.testsTabHTML(rows[1], { hosts: [{ host: 'a.example.com', cells: [{ ...cell, session }] }] });
  assert.match(html(window.TasksPage, 'hunt 12'), /data-eg="hunt" data-id="12"/);
  assert.doesNotMatch(html(window.TasksPage, 'hunt x"12'), /data-eg="hunt"/);
  assert.doesNotMatch(html(page, 'hunt 12'), /data-eg="hunt"/, 'no hunt pages on this server');
});

test('an engagement of a program starts a hunt on it, when this server has hunts', () => {
  const page = load();
  assert.doesNotMatch(page.peekHTML(rows[1]), /data-eg="new-hunt"/, 'no hunt engine');
  page._state.hunts = true;
  assert.match(page.peekHTML(rows[1]), /data-eg="new-hunt"/);
  assert.doesNotMatch(page.peekHTML({ ...rows[1], program: '' }), /data-eg="new-hunt"/, 'no program');
});

test('a saved link with the old address opens its engagement, and chosen columns are taken over once', async () => {
  for (const [at, want] of [['/engagements?e=k1', '/tasks?e=k1'], ['/tasks?e=k1', '/tasks?e=k1']]) {
    const u = new URL(at, 'https://autoar.example');
    const location = { pathname: u.pathname, search: u.search };
    const go = (how) => (_s, _t, to) => { went.push(how); const n = new URL(to, 'https://autoar.example'); location.pathname = n.pathname; location.search = n.search; };
    const went = [];
    const window = { addEventListener() {}, state: {} };
    const ctx = vm.createContext({ window, location, console, history: { pushState: go('push'), replaceState: go('replace') },
      document: { getElementById: () => null, querySelectorAll: () => [], querySelector: () => null } });
    for (const f of ['app-config-state.js', 'router-core.js', 'router-navigation.js']) vm.runInContext(read(`pages/${f}`), ctx);
    try { window.RouterNavigationPage.navigateTo('tasks'); } catch (_) { /* the page itself is not here */ }
    assert.equal(location.pathname + location.search, want, at);
    assert.ok(!went.includes('push'), 'Back does not lead to the old address');
  }

  const kept = { 'autoar.coverage.cols': '["status","hosts"]' };
  const localStorage = { getItem: (k) => (k in kept ? kept[k] : null), setItem: (k, v) => { kept[k] = v; }, removeItem: (k) => { delete kept[k]; } };
  const start = async () => {
    const el = { dataset: {}, innerHTML: '', contains: () => false, querySelector: () => null, querySelectorAll: () => [], addEventListener() {} };
    const window = { state: { view: 'tasks' }, apiFetch: async () => ({ engagements: [] }), localStorage };
    vm.runInNewContext(read('pages/tasks.js'), { window, localStorage, console, setTimeout: () => 0, clearTimeout, URL, URLSearchParams,
      document: { hidden: false, getElementById: (id) => (id === 'view-tasks' ? el : null), addEventListener() {} }, location: { origin: '', search: '', pathname: '/tasks' }, navigator: {} });
    await window.loadTasksPage();
    return plain(window.TasksPage._state.cols);
  };
  assert.deepEqual(await start(), ['kind', 'status', 'hosts']);
  assert.deepEqual(await start(), ['kind', 'status', 'hosts']);
  kept['autoar.tasks.cols'] = 'null'; // Reset columns
  assert.equal(await start(), null, 'the old choice does not come back');
});
