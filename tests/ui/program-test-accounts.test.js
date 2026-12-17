const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '../..');
const rel = 'internal/api/ui/pages/programs.js';
const src = fs.readFileSync(path.join(repoRoot, rel), 'utf8');
const EVIL = '<img src=x onerror=alert(1)>';

function load() {
  const window = { state: { _me: { role: 'admin' } }, uiIcon: () => '', showToast() {}, apiFetch: async () => ({}), apiPost: async () => ({}) };
  const context = {
    console, URL, URLSearchParams, setTimeout, clearTimeout, Date, Set, Math, JSON, encodeURIComponent, window,
    document: { getElementById: () => null, addEventListener() {}, querySelectorAll: () => [] },
  };
  context.window.document = context.document;
  vm.createContext(context);
  vm.runInContext(src, context, { filename: rel });
  return context.window.ProgramsPage;
}

const PROG = { platform: 'h1', handle: 'acme', name: 'Acme' };

test('test accounts render inert, without passwords, with Reveal only when one is stored', () => {
  const page = load();
  const html = page.testAccountsHTML(PROG, [
    { id: 4, host: `app.example.com${EVIL}`, login: `a${EVIL}@example.com`, role: 'attacker', has_password: true, note: EVIL, agent: 'autoar-hunter', secret: 'fixture-should-not-render' },
    { id: '5" onclick="x', host: 'app.example.com', login: 'v@example.com', role: 'victim', has_password: false },
    { id: 6, host: 'app.example.com', login: 'r@example.com', role: 'root" onmouseover="x', has_password: true },
  ]);
  assert.doesNotMatch(html, /<img src=x/);
  assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
  assert.doesNotMatch(html, /fixture-should-not-render/, 'a password never renders in the list');
  assert.match(html, /Test accounts \(3\)/);
  assert.equal((html.match(/data-act="ta-reveal"/g) || []).length, 2, 'Reveal only for rows with a password');
  assert.match(html, /no password/);
  assert.deepEqual([...html.matchAll(/data-ta-id="([^"]*)"/g)].map((m) => m[1]), ['4', '4', '0', '6', '6'], 'ids are numbers only');
  assert.doesNotMatch(html, /onmouseover/, 'an unknown role renders as "other"');
  assert.match(html, />other</);
  assert.match(html, /by autoar-hunter/);
  assert.match(html, /not the platform credentials above/);
  assert.match(html, /data-act="ta-add"/);
  for (const role of ['attacker', 'victim', 'admin', 'user', 'other']) assert.match(html, new RegExp(`<option value="${role}"`));
});

test('empty and failed loads say so', () => {
  const page = load();
  assert.match(page.testAccountsHTML(PROG, []), /No test accounts saved for this program yet/);
  const err = page.testAccountsHTML(PROG, [], EVIL);
  assert.match(err, /Couldn't load test accounts: &lt;img/);
  assert.doesNotMatch(err, /<img src=x/);
});

test('the drawer keeps test accounts apart from platform credentials, admins only', () => {
  assert.match(src, />Platform credentials\$\{crows\.length/);
  assert.doesNotMatch(src, />Test credentials/);
  assert.match(src, /\$\{admin \? '<section class="tri-sec" id="pd-test-accounts">/);
  assert.match(src, /window\.apiFetch\('\/api\/test-accounts\?program=' \+ encodeURIComponent\(p\.handle \|\| ''\)\)/);
  assert.match(src, /window\.apiDelete\('\/api\/test-accounts\/' \+ encodeURIComponent\(id\)\)/);
  assert.match(src, /window\.apiPost\('\/api\/test-accounts', \{/);
});
