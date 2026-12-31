// Blind XSS page: members read payloads and reports but get no write controls,
// and the captured fields (attacker- or victim-controlled) are escaped.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const src = fs.readFileSync(path.resolve(__dirname, '../../internal/api/ui/pages/blind-xss.js'), 'utf8');

const form = { innerHTML: '' }; // what Edit of the last payload opened

async function renderPage(role, reportDetail, hunts, payload) {
  const payloads = [{ id: 'p1', name: 'support form', fire_count: 2, paused: false, ...payload }];
  const edit = payloads.map((p) => ({ dataset: { id: p.id }, addEventListener: (_, click) => click({ stopPropagation() {} }) }));
  const view = { innerHTML: '', querySelector: () => null, querySelectorAll: (selector) => (selector === '.bxss-edit' ? edit : []) };
  const detail = { style: {}, innerHTML: '' };
  const reports = [{ id: 'r1', payload_id: 'p1', uri: 'https://app.example.com/x" onmouseover="alert(1)', created_at: 1765760400 }];
  const escFn = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const window = {
    state: { _me: { role, username: role } },
    isAdminUser: () => role === 'admin',
    esc: escFn,
    apiFetch: async (url) => {
      if (url.startsWith('/api/bxss/payloads')) return payloads;
      if (url.startsWith('/api/bxss/reports/')) return reportDetail;
      if (url === '/api/bxss/callbacks') return hunts;
      return { reports, total: reports.length };
    },
    showToast() {},
  };
  const document = {
    getElementById: (id) => ({ 'view-blind-xss': view, 'bxss-report-detail': detail, 'bxss-modal-overlay': { style: {} }, 'bxss-modal': form })[id] || null,
  };
  vm.runInNewContext(src, { window, document, location: { origin: 'https://asm.example.com' }, console, setTimeout, esc: escFn });
  await window.loadBlindXSSPage();
  return view.innerHTML;
}

test('members get the payload and report write controls too', async () => {
  const member = await renderPage('member');
  for (const cls of ['id="bxss-new-payload"', 'bxss-edit', 'bxss-toggle', 'bxss-delete-payload', 'bxss-delete-report']) {
    assert.ok(member.includes(cls), `member lacks ${cls}`);
  }
  assert.ok(member.includes('bxss-copy-script'), 'members still copy the payload tags');
  const admin = await renderPage('admin');
  for (const cls of ['id="bxss-new-payload"', 'bxss-edit', 'bxss-toggle', 'bxss-delete-payload', 'bxss-delete-report']) {
    assert.ok(admin.includes(cls), `admin lacks ${cls}`);
  }
});

test('captured fields cannot break out of an attribute', async () => {
  const html = await renderPage('member');
  assert.ok(!html.includes('" onmouseover="alert(1)'), 'a quote in the captured URI must be escaped');
  assert.ok(html.includes('&quot; onmouseover=&quot;alert(1)'));
});

test('what arrived for a hunt is listed with a link to it, own tests marked', async () => {
  const now = Math.floor(Date.now() / 1000);
  const html = await renderPage('member', undefined, { waiting: 3, callbacks: [
    { id: 'a', hunt: 'AutoAi run 7 (acme)', link: '/hunts/function/tasks/detail/?id=7', note: 'POST /comments, text: blind XSS <b>', last_hit: now, more: true, hits: [
      { at: now, kind: 'page', source: '203.0.113.7', page: 'https://admin.acme.test/x"><img src=x onerror=alert(1)>', user_agent: 'Chrome' },
      { at: now, kind: 'script', source: '203.0.113.7' },
      { at: now, kind: 'script', own: true, source: '172.20.0.4' },
    ] },
    { id: 'b', hunt: 'Chat 3', link: '/hunts/chat/?c=3', note: '', last_hit: now, more: false, hits: [
      { at: now, kind: 'request', own: true, source: '172.20.0.4', method: 'GET', path: '/c/b', headers: ['Accept: */*'], body: 'x' },
    ] },
  ] });
  assert.ok(html.includes('3 addresses wait for a first hit.'));
  assert.ok(html.includes('href="/hunts/function/tasks/detail/?id=7"') && html.includes('AutoAi run 7 (acme)') && html.includes('href="/hunts/chat/?c=3"'));
  assert.ok(html.includes('Script ran on https://admin.acme.test/x&quot;&gt;&lt;img'), 'the run of the script comes first, escaped');
  assert.ok(!html.includes('<img src=x onerror=alert(1)>') && !html.includes('XSS <b>'));
  assert.equal(html.split('>Own test<').length - 1, 1, 'only the address nobody else opened');
  assert.ok(html.includes('3+ hits') && html.includes('1 hit<'));
  assert.ok((await renderPage('member')).includes('Nothing has arrived for an AutoAi run yet.'));
});

test('what somebody typed into a payload stays text in the form that edits it', async () => {
  const typed = '"></textarea><img src=x onerror=alert(1)>';
  await renderPage('admin', undefined, undefined, { id: typed, allow_origins: ['https://a.example', typed], deny_origins: [typed], dedup_on: ['uri', typed] });
  assert.ok(form.innerHTML.includes('https://a.example\n&quot;&gt;&lt;/textarea&gt;'), 'the form was not opened');
  assert.ok(!form.innerHTML.includes('<img'), form.innerHTML);
});
