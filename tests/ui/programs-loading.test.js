// What the Programs page says while there is no program to show: only what is true.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const FILE = path.resolve(__dirname, '../../internal/api/ui/pages/programs.js');
const ACME = { platform: 'it', handle: 'acme', name: 'Acme', state: 'open', type_counts: { web: 1 } };
const TOKENS = { has_h1_token: true, has_bc_token: true, has_it_token: true, has_ha_token: true };
const settled = () => new Promise((r) => setImmediate(r));

// open loads the page; answer is what /api/scope/programs gives.
function open(answer, platform = 'all', more = {}) {
  const elements = {};
  ['programs-container', 'programs-stats-bar', 'programs-search', 'programs-policy-search', 'programs-platform-filter']
    .forEach((id) => { elements[id] = { id, value: '', innerHTML: '', style: {} }; });
  elements['programs-platform-filter'].value = platform;
  const document = { getElementById: (id) => elements[id] || null, addEventListener() {}, querySelectorAll: () => [] };
  const window = {
    state: { _me: { role: 'admin' }, view: 'programs' },
    document,
    emptyState: (_icon, title, desc) => `${title}. ${desc}`,
    uiIcon: () => '',
    apiFetch: async (url) => (url.startsWith('/api/scope/programs?') ? answer() : { credentials: [] }),
  };
  vm.runInNewContext(fs.readFileSync(FILE, 'utf8'), { console, URL, URLSearchParams, setTimeout, clearTimeout, window, document, ...more });
  return {
    window,
    filter: elements['programs-platform-filter'],
    page: window.ProgramsPage,
    list: () => elements['programs-container'].innerHTML,
    stats: () => elements['programs-stats-bar'].innerHTML,
  };
}

test('a list that is not there yet is loading, whatever answers first', async () => {
  let answer;
  const { page, list } = open(() => new Promise((r) => { answer = r; }));
  const loaded = page.loadPrograms();
  await settled(); // the test credentials came in and drew the list again
  assert.match(list(), /Loading programs/);
  page.toggleFlag('bounty');
  assert.match(list(), /Loading programs/);
  page.clearFacets();
  answer({ programs: [ACME], scope_included: true, ...TOKENS });
  await loaded;
  assert.match(list(), /data-prog-key="it:acme"/);
});

test('a platform that gave nothing is named, the credentials are not blamed', async () => {
  const failed = { h1: 'timeout', bc: 'error' };
  const none = open(async () => ({ programs: [], failed, scope_included: true, ...TOKENS }));
  await none.page.loadPrograms();
  assert.equal(none.list(), 'No programs loaded. HackerOne did not answer in time. Bugcrowd could not be read. Try again in a few minutes.');

  const some = open(async () => ({ programs: [ACME], failed, scope_included: true, ...TOKENS }));
  await some.page.loadPrograms();
  assert.match(some.list(), /data-prog-key="it:acme"/);
  assert.match(some.stats(), /HackerOne did not answer in time/);

  const other = open(async () => ({ programs: [], failed, scope_included: true, ...TOKENS }), 'it');
  await other.page.loadPrograms();
  assert.doesNotMatch(other.list() + other.stats(), /HackerOne|Bugcrowd/);
});

test('filters are blamed when they hide everything, the credentials when nothing came', async () => {
  const hidden = open(async () => ({ programs: [ACME], scope_included: true, ...TOKENS }));
  await hidden.page.loadPrograms();
  hidden.page.toggleType('ios');
  assert.equal(hidden.list(), 'No programs found. Try adjusting your filters.');

  const none = open(async () => ({ programs: [], scope_included: true, ...TOKENS }));
  await none.page.loadPrograms();
  assert.equal(none.list(), 'No programs found. Check your API credentials in Settings.');
});

test('a list that failed to load says so until the next one', async () => {
  const { page, list } = open(async () => { throw new Error('HTTP 502'); });
  await page.loadPrograms();
  page.toggleFlag('bounty');
  assert.match(list(), /Failed to load.*HTTP 502/s);
});

test('an address that names a program opens it once, out of the whole list', async () => {
  const location = { pathname: '/programs', search: '?platform=it&handle=acme%26co' };
  const history = { replaceState: (_, __, url) => { location.search = ''; assert.equal(url, '/programs'); } };
  const p = open(async () => ({ programs: [ACME, { ...ACME, handle: 'acme&co' }], scope_included: true, ...TOKENS }), 'h1', { location, history });
  const asked = [], said = [];
  const fetch = p.window.apiFetch;
  p.window.apiFetch = (url) => { if (!url.startsWith('/api/scope/program-detail?')) return fetch(url); asked.push(url); return Promise.reject(new Error('busy')); };
  p.window.showToast = (...a) => said.push(a.join(' | '));
  const visit = async () => { p.page.openFromAddress(); p.page.refreshNow(); await new Promise((r) => setTimeout(r, 300)); };
  await visit();
  assert.deepEqual([asked, said, p.filter.value], [['/api/scope/program-detail?platform=it&handle=acme%26co&name=Acme'], ['error | Program detail | busy'], 'all']);
  await visit();
  assert.equal(asked.length, 1, 'a Refresh does not open it again');
  location.search = '?platform=it&handle=gone';
  await visit();
  assert.match(said.at(-1), /Program not found/, 'said as soon as the list is here');
});
