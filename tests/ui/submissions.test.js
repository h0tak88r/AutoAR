// Findings → Submissions: every platform report in one Notion-style database.
// Rows are escaped, members never see bounty amounts, filters and sorting
// narrow what the table and board show, and the view is wired into Findings.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui');
const read = (rel) => fs.readFileSync(path.join(uiDir, rel), 'utf8');

function load(data) {
  const store = {};
  const window = {
    apiFetch: async () => data,
    apiPost: async () => ({}),
    uiIcon: () => '',
  };
  const ctx = {
    window, console, setTimeout, clearTimeout, URL, Date,
    document: { getElementById: () => null, activeElement: null },
    localStorage: { getItem: (k) => store[k] || null, setItem: (k, v) => { store[k] = v; } },
  };
  vm.runInNewContext(read('pages/html-escape.js'), ctx);
  window.esc = window.HtmlEscapePage.esc;
  vm.runInNewContext(read('pages/submissions.js'), ctx);
  return window.FindingsSubmissions;
}

function box() {
  return {
    innerHTML: '', dataset: {}, isConnected: true,
    querySelector(sel) { return sel === '.sb-root' && this.innerHTML.includes('sb-root') ? {} : null; },
    addEventListener() {},
  };
}

const now = Math.floor(Date.now() / 1000);
const rows = [
  { platform: 'h1', report_id: '1', title: '<img src=x onerror=alert(1)> IDOR', program: 'Example', state: 'triaged', status: 'triaged', severity: 'high', bounty: 0, submitted_at: now - 86400 * 3, last_activity_at: now - 60, url: 'https://hackerone.com/reports/1' },
  { platform: 'bc', report_id: 'b2', title: 'XSS in search', program: 'Example BC', state: 'unresolved', status: 'triaged', severity: 'P3', needs_action: true, submitted_at: now - 86400 * 9, url: 'https://bugcrowd.com/submissions/b2' },
  { platform: 'ywh', report_id: '3', title: 'SSRF', program: 'Example YWH', state: 'resolved', status: 'resolved', prev_state: 'accepted', status_changed_at: now - 3600, severity: 'medium', bounty: 150, currency: 'EUR', submitted_at: now - 86400 * 30, url: 'https://yeswehack.com/user/reports/3' },
  { platform: 'h1', report_id: '4', title: 'Open redirect', program: 'Example', state: 'duplicate', status: 'duplicate', submitted_at: now - 86400 * 60, url: 'https://hackerone.com/reports/4' },
];
const payload = (show) => ({
  items: show ? rows : rows.map((r) => ({ ...r, bounty: 0, currency: '' })), show_bounty: show, last_sync: now - 120, every_minutes: 15,
  platforms: [{ platform: 'h1', accounts: 1, count: 2 }, { platform: 'bc', accounts: 1, count: 1, error: '' }, { platform: 'ywh', accounts: 0, count: 0, error: 'no Bugcrowd account has an API token — add one in Settings' }],
});

test('the table escapes report text and links each row to its platform report', async () => {
  const s = load(payload(true));
  const b = box();
  await s.render(b);
  assert.doesNotMatch(b.innerHTML, /<img src=x/);
  assert.match(b.innerHTML, /&lt;img src=x onerror=alert\(1\)&gt; IDOR/);
  assert.match(b.innerHTML, /href="https:\/\/hackerone\.com\/reports\/1" target="_blank" rel="noopener noreferrer"/);
  assert.match(b.innerHTML, /your move/);
  assert.match(b.innerHTML, /moved/);
  assert.doesNotMatch(b.innerHTML, /Bounty|€150/); // bounty never shows on the findings tab, owner included
  assert.match(b.innerHTML, /4 of 4/);
  assert.match(b.innerHTML, /no Bugcrowd account has an API token/);
});

test('members get no bounty column, amounts or totals', async () => {
  const s = load(payload(false));
  const b = box();
  await s.render(b);
  assert.doesNotMatch(b.innerHTML, /Bounty|€|\$/);
  assert.match(b.innerHTML, /Open<\/span>/);
});

test('filters, search and sort narrow and order the rows', async () => {
  const s = load(payload(true));
  await s.render(box());
  const st = s._state;
  const ids = () => s._sorted(s._filtered()).map((r) => r.report_id);
  assert.deepEqual(ids(), ['1', '3', 'b2', '4']);
  st.platform = 'h1';
  assert.deepEqual(ids(), ['1', '4']);
  st.platform = ''; st.status = 'open';
  assert.deepEqual(ids().sort(), ['1', 'b2']);
  st.status = 'action';
  assert.deepEqual(ids(), ['b2']);
  st.status = 'closed';
  assert.deepEqual(ids(), ['4']);
  st.status = ''; st.q = 'example ywh';
  assert.deepEqual(ids(), ['3']);
  st.q = ''; st.sort = 'submitted'; st.dir = 1;
  assert.deepEqual(ids(), ['4', '3', 'b2', '1']);
  st.sort = 'severity'; st.dir = -1;
  assert.equal(ids()[0], '1');
});

test('the board puts each report in its status column', async () => {
  const s = load(payload(true));
  s._state.view = 'board';
  const b = box();
  await s.render(b);
  const col = (label) => b.innerHTML.split('<section class="eg-bcol">').slice(1).find((c) => c.includes(`>${label}</span>`));
  assert.match(col('Triaged'), /XSS in search/);
  assert.match(col('Triaged'), /IDOR/);
  assert.match(col('Resolved'), /SSRF/);
  assert.match(col('Closed'), /Open redirect/);
  assert.match(col('New'), /Nothing here/);
});

test('grouped views add a header per program', async () => {
  const s = load(payload(true));
  s._state.view = 'program';
  const b = box();
  await s.render(b);
  assert.equal((b.innerHTML.match(/class="eg-grp"/g) || []).length, 3);
});

test('the Findings page wires the Submissions view and loads its script first', () => {
  const html = read('index.html');
  assert.ok(html.indexOf('/ui/pages/submissions.js') > 0 && html.indexOf('/ui/pages/submissions.js') < html.indexOf('/ui/pages/findings.js'));
  const fx = read('pages/findings.js');
  assert.match(fx, /data-fx-subs/);
  assert.match(fx, /view'\) === 'submissions'/);
  assert.match(fx, /FindingsSubmissions\.render\(box\)/);
});
