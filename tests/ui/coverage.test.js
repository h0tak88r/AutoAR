// Coverage map: hosts take the most useful state of their cells, the work
// splits into blocked / in progress / done / not tested (plus class gaps), the
// graph escapes everything it draws, and the view is an admin-only Workspace
// page that Tasks cards link to.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui');
const read = (rel) => fs.readFileSync(path.join(uiDir, rel), 'utf8');

function load(file, name) {
  const window = {};
  const document = { getElementById: () => null };
  const ctx = { window, document, console, setTimeout, clearTimeout, URL, Map, Set };
  vm.runInNewContext(read('pages/html-escape.js'), ctx);
  window.esc = window.HtmlEscapePage.esc;
  vm.runInNewContext(read(file), ctx);
  return window[name];
}

const cell = (cls, result, extra) => ({ id: Math.floor(Math.random() * 1e6), class: cls, result, updated_at: 1, ...(extra || {}) });

const data = {
  program: { platform: 'h1', handle: 'acme' },
  classes: ['idor', 'xss'],
  hosts: [
    { host: 'api.acme.com', live: true, findings: 2, cells: [cell('idor', 'finding'), cell('xss', 'clean')] },
    { host: 'pay.acme.com', live: true, findings: 0, cells: [cell('idor', 'blocked', { detail: 'needs a second account' })] },
    { host: 'app.acme.com', live: true, findings: 0, cells: [cell('xss', 'partial'), cell('sqli', 'retry')] },
    { host: 'old.acme.com', live: true, findings: 0, cells: [] },
  ],
};

test('a host shows its most useful state', () => {
  const { hostState } = load('pages/coverage.js', 'CoveragePage');
  assert.equal(hostState(data.hosts[0]), 'finding');
  assert.equal(hostState(data.hosts[1]), 'blocked');
  assert.equal(hostState(data.hosts[2]), 'retry');
  assert.equal(hostState(data.hosts[3]), 'untested');
});

test('the work splits into blocked, in progress, done, not tested and class gaps', () => {
  const { buckets } = load('pages/coverage.js', 'CoveragePage');
  const b = JSON.parse(JSON.stringify(buckets(data, ['idor']))); // plain arrays: buckets runs in another realm
  assert.deepEqual(b.blocked.map((c) => c.host), ['pay.acme.com']);
  assert.equal(b.blocked[0].detail, 'needs a second account');
  assert.deepEqual(b.working.map((c) => c.result).sort(), ['partial', 'retry']);
  assert.deepEqual(b.done.map((c) => c.result).sort(), ['clean', 'finding']);
  assert.deepEqual(b.untested.map((h) => h.host), ['old.acme.com']);
  // idor: api has a finding; pay is only blocked; app and old never got a result.
  assert.deepEqual(b.gaps.map((g) => g.host), ['pay.acme.com', 'app.acme.com', 'old.acme.com']);
});

test('filters pick hosts by the results of their cells', () => {
  const { matchesFilter } = load('pages/coverage.js', 'CoveragePage');
  const pick = (f) => data.hosts.filter((h) => matchesFilter(h, f)).map((h) => h.host);
  assert.deepEqual(pick('blocked'), ['pay.acme.com']);
  assert.deepEqual(pick('working'), ['app.acme.com']);
  assert.deepEqual(pick('untested'), ['old.acme.com']);
  assert.equal(pick('all').length, 4);
});

test('the matrix draws hosts x classes, folds untested hosts, and escapes', () => {
  const { matrixHTML, matrixModel } = load('pages/coverage.js', 'CoveragePage');
  const html = matrixHTML(data, {});
  assert.match(html, /<table class="cv-matrix">/);
  assert.match(html, /data-cv-host="api\.acme\.com"/);
  // One square per host x class: api's idor is a finding, its xss clean.
  assert.match(html, /class="cv-cell cv-r-finding" data-cv-cell="1" data-host="api\.acme\.com" data-class="idor"/);
  assert.match(html, /class="cv-cell cv-r-clean" data-cv-cell="1" data-host="api\.acme\.com" data-class="xss"/);
  // An untested pair is an empty square that records a test.
  assert.match(html, /class="cv-cell cv-r-untested" data-cv-cell="1" data-host="pay\.acme\.com" data-class="xss" aria-label="xss on pay\.acme\.com: not tested, record a test"/);
  // Status is never color alone: each filled square carries a glyph and an aria label.
  assert.match(html, /aria-label="idor on api\.acme\.com: Finding"><span class="cv-glyph" aria-hidden="true">!<\/span>/);
  assert.match(html, /Show 1 host nobody tested/);
  assert.doesNotMatch(html, /data-cv-host="old\.acme\.com"/);
  assert.match(matrixHTML(data, { showUntested: true }), /data-cv-host="old\.acme\.com"/);
  assert.match(matrixHTML(data, { filter: 'untested' }), /data-cv-host="old\.acme\.com"/);
  assert.doesNotMatch(matrixHTML(data, { filter: 'blocked' }), /data-cv-host="api\.acme\.com"/);

  // Columns: every tested class (filtering never moves them), then untested common classes.
  const cols = matrixModel(data, { filter: 'blocked' }).cols.map((c) => `${c.name}${c.tested ? '' : '?'}`);
  assert.equal(JSON.stringify(cols.slice(0, 3)), JSON.stringify(['idor', 'sqli', 'xss']));
  assert.ok(cols.includes('ssrf?') && !cols.includes('idor?'));

  // Two cells on one pair: the square shows the most useful result and the count.
  const two = { hosts: [{ host: 'a.acme.com', cells: [cell('idor', 'clean', { area: '/a' }), cell('idor', 'blocked', { area: '/b' })] }] };
  assert.match(matrixHTML(two, {}), /class="cv-cell cv-r-blocked"[^>]*aria-label="idor on a\.acme\.com: Blocked, 2 areas"/);

  const evil = { target: 'x.com', hosts: [{ host: '<img src=x onerror=alert(1)>', cells: [cell('<b>x</b>', 'clean', { area: '"><svg onload=1>', detail: '</title><script>' })] }] };
  const out = matrixHTML(evil, {});
  assert.doesNotMatch(out, /<img|<b>|<script>|"><svg onload/);
  assert.equal(matrixHTML({ hosts: [] }, {}), '');
});

test('the host filter chips count hosts after the search', () => {
  const { filterCounts } = load('pages/coverage.js', 'CoveragePage');
  assert.deepEqual({ ...filterCounts(data, '') }, { all: 4, finding: 1, blocked: 1, working: 1, clean: 1, untested: 1 });
  assert.deepEqual({ ...filterCounts(data, 'pay.') }, { all: 1, finding: 0, blocked: 1, working: 0, clean: 0, untested: 0 });
  assert.equal(filterCounts(data, 'SECOND ACCOUNT').blocked, 1, 'the search reads cell notes, any case');
});

test('the page has no card without padding and keeps the work lists in tabs', () => {
  const css = read('styles.css');
  assert.match(css, /\.cv-card \{[^}]*padding: 16px 18px/);
  const js = read('pages/coverage.js');
  assert.doesNotMatch(js, /class="card cv-/, 'cv sections use .cv-card (the shared .card has no padding)');
  for (const t of ['blocked', 'untested', 'working', 'done']) assert.match(js, new RegExp(`\\['${t}', '`));
  // Tooltips build their text with textContent: cell text is written by agents.
  const tip = js.slice(js.indexOf('function showTip'), js.indexOf('// ── data'));
  assert.doesNotMatch(tip, /innerHTML/);
});

test('the map query names a program or a target', () => {
  const { mapQuery } = load('pages/coverage.js', 'CoveragePage');
  assert.equal(mapQuery('h1|acme', ''), 'platform=h1&program=acme');
  assert.equal(mapQuery('', 'acme.com'), 'target=acme.com');
});

test('Coverage Map is a member-visible Workspace page with its own route', () => {
  const html = read('index.html');
  const workspace = html.slice(html.indexOf('id="nav-section-workspace"'), html.indexOf('id="nav-group-system"'));
  assert.match(workspace, /id="nav-coverage"/);
  assert.match(html, /<div class="view" id="view-coverage">/);
  assert.match(html, /<script defer src="\/ui\/pages\/coverage\.js"><\/script>/);
  assert.match(read('pages/app-config-state.js'), /'coverage'/);
  assert.match(read('pages/router-core.js'), /coverage: '\/coverage'/);
  assert.match(read('pages/polling.js'), /case 'coverage': window\.loadCoveragePage\(\)/);
  assert.doesNotMatch(read('pages/dashboard-bootstrap.js'), /MEMBER_HIDDEN_VIEWS = \[[^\]]*'coverage'[^\]]*\]/);
});

test('an engagement card links to its program coverage map', () => {
  const { coverageRef } = load('pages/tasks.js', 'TasksPage');
  assert.deepEqual({ ...coverageRef({ kind: 'engagement', source: 'program:h1|acme' }) }, { platform: 'h1', program: 'acme' });
  assert.deepEqual({ ...coverageRef({ kind: 'engagement', platform: 'ywh', program_url: 'https://yeswehack.com/programs/acme-bbp' }) }, { platform: 'ywh', program: 'acme-bbp' });
  assert.equal(coverageRef({ kind: 'task', source: 'program:h1|acme' }), null);
  assert.equal(coverageRef({ kind: 'engagement', program_url: '' }), null);
  assert.match(read('pages/tasks.js'), /data-tk="coverage"/);
});
